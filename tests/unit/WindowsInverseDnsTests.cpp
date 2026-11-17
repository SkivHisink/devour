#include "agent/windows/WindowsInverseDns.h"

#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>

namespace {
using namespace devour::agent;
using Bytes = std::vector<std::uint8_t>;
void expect(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
void put(Bytes& out, unsigned n) { out.push_back(static_cast<std::uint8_t>(n >> 8U)); out.push_back(static_cast<std::uint8_t>(n)); }
void put32(Bytes& out, unsigned n) { put(out, n >> 16U); put(out, n); }
void name(Bytes& out, std::string_view host)
{
    for (std::size_t p = 0U; p < host.size();) {
        const auto dot = host.find('.', p), end = dot == std::string_view::npos ? host.size() : dot;
        out.push_back(static_cast<std::uint8_t>(end - p)); out.insert(out.end(), host.begin() + p, host.begin() + end); p = end + 1U;
    }
    out.push_back(0U);
}
Bytes query(std::string_view host = "www.example.test", unsigned type = 1U)
{
    Bytes out; put(out, 0x1234U); put(out, 0x100U); put(out, 1U); put(out, 0U); put(out, 0U); put(out, 0U);
    name(out, host); put(out, type); put(out, 1U); return out;
}
std::string queryName(std::span<const std::uint8_t> q)
{
    std::string result;
    for (std::size_t p = 12U; p < q.size() && q[p];) {
        const auto count = q[p++]; if (!result.empty()) result.push_back('.');
        result.append(reinterpret_cast<const char*>(q.data() + p), count); p += count;
    }
    return result;
}
Bytes base(std::span<const std::uint8_t> q, unsigned answers = 1U, unsigned rcode = 0U)
{
    Bytes out(q.begin(), q.end()); out[2] = 0x81U; out[3] = static_cast<std::uint8_t>(0x80U | rcode);
    out[6] = static_cast<std::uint8_t>(answers >> 8U); out[7] = static_cast<std::uint8_t>(answers); return out;
}
void record(Bytes& out, std::string_view host, unsigned type, unsigned ttl, const Bytes& data)
{
    name(out, host); put(out, type); put(out, 1U); put32(out, ttl); put(out, static_cast<unsigned>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
}
Bytes address(std::span<const std::uint8_t> q, unsigned ttl = 10U, std::uint8_t last = 9U)
{
    auto out = base(q); const bool v6 = q[q.size() - 3U] == 28U;
    if (v6) { Bytes ip(16U); ip[0] = 0x20U; ip[1] = 1U; ip[2] = 0x0dU; ip[3] = 0xb8U; ip[15] = last;
        record(out, queryName(q), 28U, ttl, ip); }
    else record(out, queryName(q), 1U, ttl, {203U, 0U, 113U, last});
    return out;
}
class Backend final : public IWindowsInverseDnsBackend {
public:
    unsigned calls{0U}, tcpCalls{0U};
    std::vector<std::string> hosts;
    WindowsInverseDnsNetwork seen;
    WindowsInverseDnsExchangeStatus status;
    std::function<Bytes(std::span<const std::uint8_t>, bool)> action = [](auto q, bool) { return address(q); };
    Bytes exchange(const WindowsInverseDnsNetwork& network, std::span<const std::uint8_t> q, bool tcp) override
    { ++calls; if (tcp) ++tcpCalls; seen = network; hosts.push_back(queryName(q)); return action(q, tcp); }
    WindowsInverseDnsExchangeStatus lastExchangeStatus() const noexcept override { return status; }
};
WindowsInverseDnsNetwork network()
{ return {.interfaceIndex = 17U, .dnsServers = {{.family = WireGuardAddressFamily::Ipv4, .bytes = {10U, 7U, 0U, 1U}}},
    .interfaceLuid = 69U, .sourceAddresses = {{.family = WireGuardAddressFamily::Ipv4, .bytes = {10U, 7U, 0U, 2U}}}}; }
unsigned rcode(const Bytes& response) { return response.empty() ? 99U : response[3] & 15U; }
void lifecycleAndTtl()
{
    auto backend = std::make_shared<Backend>(); unsigned protectedCalls = 0U; std::vector<WireGuardIpPrefix> protectedPrefixes;
    WindowsInverseDnsController controller(backend, [&](const auto& prefixes) { ++protectedCalls; protectedPrefixes = prefixes; return true; });
    expect(controller.setDomains({"example.test"}), "canonical domains refused");
    expect(!controller.setDomains({"Example.test"}) && !controller.setDomains({"example.test", "example.test"}) &&
        !controller.setDomains({"-example.test"}), "noncanonical domains accepted");
    expect(windowsInverseDnsMatches("example.test", controller.domains()) && windowsInverseDnsMatches("a.b.example.test", controller.domains()) &&
        !windowsInverseDnsMatches("notexample.test", controller.domains()), "suffix label boundary wrong");
    const auto now = WindowsInverseDnsTime(std::chrono::seconds(100));
    expect(rcode(controller.answer(query(), now)) == 2U && backend->calls == 0U, "offline DNS escaped");
    controller.setNetwork(network());
    expect(rcode(controller.answer(query("other.test"), now)) == 5U && backend->calls == 0U, "unrelated DNS forwarded");
    const auto answer = controller.answer(query(), now);
    expect(rcode(answer) == 0U && protectedCalls == 1U && protectedPrefixes.size() == 1U && protectedPrefixes[0].prefixLength == 32U &&
        backend->seen == network(), "IPv4 answer escaped before bound route protection");
    expect(rcode(controller.answer(query("example.test", 28U), now)) == 0U && protectedPrefixes.size() == 2U &&
        protectedPrefixes[1].prefixLength == 128U, "IPv6 route not installed");
    controller.refresh(now + std::chrono::seconds(9)); expect(backend->calls == 2U, "refreshed before TTL");
    controller.refresh(now + std::chrono::seconds(10)); expect(backend->calls == 4U, "TTL refresh missing");
    controller.setNetwork({}); controller.refresh(now + std::chrono::seconds(100));
    expect(backend->calls == 4U && rcode(controller.answer(query(), now)) == 2U && controller.learnedPrefixes().size() == 2U,
        "down state released learned protection or used direct DNS");
    controller.setNetwork(network()); controller.refresh(now + std::chrono::seconds(101)); expect(backend->calls == 6U, "reconnect did not renew learned names");
    expect(controller.setDomains({"replacement.test"}) && controller.learnedPrefixes().size() == 2U, "domain replacement unguarded app-held IPs");
    controller.resetAfterDisarm(); expect(controller.learnedPrefixes().empty(), "explicit disarm retained stale model");
}
void errorsAndFallback()
{
    auto backend = std::make_shared<Backend>(); bool allow = false; unsigned guards = 0U;
    WindowsInverseDnsController controller(backend, [&](const auto&) { ++guards; return allow; });
    expect(controller.setDomains({"example.test"}), "setup"); controller.setNetwork(network()); const auto now = WindowsInverseDnsTime{};
    expect(rcode(controller.answer(query(), now)) == 2U && controller.learnedPrefixes().empty(), "failed guard returned address");
    allow = true;
    backend->action = [](auto q, bool tcp) { auto out = tcp ? address(q) : base(q, 0U); if (!tcp) out[2] |= 2U; return out; };
    expect(rcode(controller.answer(query(), now)) == 0U && backend->tcpCalls == 1U, "truncated UDP did not retry bound TCP");
    backend->action = [](auto q, bool) { auto out = address(q); out[0] ^= 1U; return out; };
    expect(rcode(controller.answer(query(), now)) == 2U, "mismatched transaction returned");
    backend->action = [](auto q, bool) { auto out = address(q); out.pop_back(); return out; };
    expect(rcode(controller.answer(query(), now)) == 2U, "short response returned");
    backend->action = [](auto q, bool) { return base(q, 0U, 3U); };
    expect(rcode(controller.answer(query(), now)) == 3U && controller.learnedPrefixes().size() == 1U, "NXDOMAIN discarded guards or became success");
    backend->action = [](auto q, bool) { return address(q, 0U, 10U); };
    expect(rcode(controller.answer(query(), now)) == 0U, "TTL zero refused instead of protected");
    const auto calls = backend->calls; controller.refresh(now + std::chrono::seconds(1)); expect(backend->calls == calls + 1U, "TTL zero not refreshed");
    const auto beforeHints = backend->calls;
    expect(rcode(controller.answer(query("www.example.test", 65U), now)) == 0U && backend->calls == beforeHints,
        "HTTPS hints bypassed guarded address resolution");
    expect(rcode(controller.answer(query("www.example.test", 5U), now)) == 0U && backend->calls == beforeHints,
        "standalone CNAME exposed a canonical name outside suffix steering");
    expect(controller.answer(Bytes{0U, 0U}, now).empty() && guards > 0U, "malformed packet accepted");
}
void cname()
{
    auto backend = std::make_shared<Backend>(); unsigned guards = 0U;
    WindowsInverseDnsController controller(backend, [&](const auto& prefixes) { ++guards; return prefixes.size() == 1U; });
    expect(controller.setDomains({"example.test"}), "setup"); controller.setNetwork(network());
    backend->action = [](auto q, bool) {
        if (queryName(q) == "edge.cdn.test") return address(q, 60U);
        auto out = base(q); Bytes alias; name(alias, "edge.cdn.test"); record(out, queryName(q), 5U, 3U, alias); return out;
    };
    const auto now = WindowsInverseDnsTime{}; const auto result = controller.answer(query(), now);
    expect(rcode(result) == 0U && result[7] == 2U && backend->hosts == std::vector<std::string>{"www.example.test", "edge.cdn.test"} &&
        guards == 1U, "CNAME external follow-up escaped tunnel or returned before final guard");
    controller.refresh(now + std::chrono::seconds(2)); expect(backend->calls == 2U, "CNAME refreshed too early");
    controller.refresh(now + std::chrono::seconds(3)); expect(backend->calls == 4U, "CNAME minimum TTL ignored");
    backend->action = [](auto q, bool) { auto out = base(q); Bytes alias; name(alias, queryName(q)); record(out, queryName(q), 5U, 1U, alias); return out; };
    expect(rcode(controller.answer(query(), now)) == 2U, "CNAME loop returned");
    expect(rcode(controller.answer(query("www.example.test", 15U), now)) == 2U, "non-address CNAME could trigger direct follow-up DNS");
}
void negativeTtlAndCapacity()
{
    auto backend = std::make_shared<Backend>(); WindowsInverseDnsController controller(backend, [](const auto&) { return true; });
    expect(controller.setDomains({"example.test"}), "setup"); controller.setNetwork(network());
    backend->action = [](auto q, bool) {
        auto out = base(q, 0U, 3U); out[9] = 1U;
        Bytes soa; name(soa, "ns.example.test"); name(soa, "hostmaster.example.test");
        for (unsigned i = 0U; i < 4U; ++i) put32(soa, 100U);
        put32(soa, 2U); record(out, "example.test", 6U, 30U, soa); return out;
    };
    const auto now = WindowsInverseDnsTime{};
    expect(rcode(controller.answer(query(), now)) == 3U, "NXDOMAIN SOA failed");
    controller.refresh(now + std::chrono::seconds(1)); expect(backend->calls == 1U, "negative TTL too early");
    controller.refresh(now + std::chrono::seconds(2)); expect(backend->calls == 2U, "negative SOA minimum not honored");
    backend->action = [](auto q, bool) { return address(q, 100U, static_cast<std::uint8_t>(std::stoi(queryName(q).substr(1U)))); };
    for (unsigned i = 0U; i < MaximumWindowsInverseDnsAddresses; ++i)
        expect(rcode(controller.answer(query("h" + std::to_string(i) + ".example.test"), now)) == 0U, "learned cap rejected too soon");
    expect(rcode(controller.answer(query("h200.example.test"), now)) == 2U && controller.learnedPrefixes().size() == MaximumWindowsInverseDnsAddresses,
        "route capacity overflow returned unprotected address");
}
void additionalAddresses()
{
    auto backend = std::make_shared<Backend>(); std::vector<WireGuardIpPrefix> guarded;
    WindowsInverseDnsController controller(backend, [&](const auto& prefixes) { guarded = prefixes; return true; });
    expect(controller.setDomains({"example.test"}), "setup"); controller.setNetwork(network());
    backend->action = [](auto q, bool) {
        auto out = address(q); out[11] = 2U;
        Bytes ipv6(16U); ipv6[0] = 0x20U; ipv6[1] = 1U; ipv6[15] = 7U;
        record(out, queryName(q), 28U, 20U, ipv6);
        record(out, "poison.unrelated.test", 1U, 20U, {198U, 51U, 100U, 77U});
        return out;
    };
    const auto result = controller.answer(query(), WindowsInverseDnsTime{});
    expect(rcode(result) == 0U && guarded.size() == 2U && guarded[1].prefixLength == 128U && result[7] == 2U && result[11] == 0U,
        "same-owner Additional AAAA escaped guard or unrelated Additional leaked");
    const std::string wire(result.begin(), result.end());
    expect(wire.find("poison") == std::string::npos, "unrelated address poisoning survived sanitization");
    backend->action = [](auto q, bool) {
        auto out = base(q, 0U); out[11] = 1U;
        record(out, "poison.unrelated.test", 1U, 20U, {198U, 51U, 100U, 77U}); return out;
    };
    const auto empty = controller.answer(query(), WindowsInverseDnsTime{});
    expect(rcode(empty) == 0U && empty[7] == 0U && empty[11] == 0U && guarded.size() == 2U,
        "empty selected answer forwarded unrelated Additional address");
}
void primesBothFamilies()
{
    auto backend = std::make_shared<Backend>(); WindowsInverseDnsController controller(backend, [](const auto&) { return true; });
    expect(controller.setDomains({"example.test", "second.test"}), "setup");
    const auto now = WindowsInverseDnsTime{}; controller.primeDomains(now);
    controller.refresh(now); expect(backend->calls == 0U, "priming escaped offline");
    controller.setNetwork(network()); controller.refresh(now);
    expect(backend->calls == 4U && controller.learnedPrefixes().size() == 2U, "configured apexes not primed for both families");
    controller.primeDomains(now); controller.refresh(now); expect(backend->calls == 4U, "priming duplicated queries");
}
void bindingIdentityAndDomainLimit()
{
    auto bound = network(); const auto source = bound.sourceAddresses.front();
    expect(windowsInverseDnsBindingMatches(bound, bound.interfaceLuid, bound.interfaceIndex, source), "exact identity rejected");
    expect(!windowsInverseDnsBindingMatches(bound, bound.interfaceLuid + 1U, bound.interfaceIndex, source), "recycled interface index accepted");
    expect(!windowsInverseDnsBindingMatches(bound, bound.interfaceLuid, bound.interfaceIndex + 1U, source), "wrong index accepted");
    auto wrongSource = source; ++wrongSource.bytes[3];
    expect(!windowsInverseDnsBindingMatches(bound, bound.interfaceLuid, bound.interfaceIndex, wrongSource), "foreign source address accepted");
    auto backend = std::make_shared<Backend>(); WindowsInverseDnsController controller(backend, [](const auto&) { return true; });
    std::vector<std::string> domains;
    for (unsigned i = 0U; i < 128U; ++i) domains.push_back("h" + std::to_string(i) + ".test");
    expect(controller.setDomains(domains), "agent contract domain limit rejected");
    domains.push_back("overflow.test"); expect(!controller.setDomains(domains), "domain limit overflow accepted");
    bound.interfaceLuid = 0U; controller.setNetwork(bound);
    expect(rcode(controller.answer(query("h1.test"), WindowsInverseDnsTime{})) == 2U && backend->calls == 0U, "unfenced identity forwarded");
}

void excludedDomainsPublishEveryActualAnswerBeforeReturning()
{
    auto backend = std::make_shared<Backend>();
    std::vector<WireGuardIpPrefix> published;
    bool publishAllowed = true;
    WindowsInverseDnsController controller(backend, [&](const auto& prefixes) {
        if (!publishAllowed) return false;
        published = prefixes; return true;
    });
    expect(controller.setDomains({"api.ipify.org"}, true), "exclude suffix refused");
    controller.setNetwork(network());
    unsigned generation = 0U;
    backend->action = [&](auto q, bool) {
        auto out = base(q, 2U);
        record(out, queryName(q), 1U, 1U, generation == 0U ? Bytes{8U, 6U, 112U, 0U} : Bytes{104U, 26U, 12U, 205U});
        record(out, queryName(q), 1U, 1U, {8U, 47U, 69U, 0U});
        // Same-owner IPv6 Additional must not escape the IPv4 Exclude path.
        out[11] = 1U; Bytes v6(16U); v6[0] = 0x26U; v6[1] = 6U;
        record(out, queryName(q), 28U, 1U, v6);
        return out;
    };
    const auto now = WindowsInverseDnsTime{};
    const auto first = controller.answer(query("api.ipify.org"), now);
    expect(rcode(first) == 0U && first[7] == 2U && first[11] == 0U && published.size() == 2U,
        "first multi-IP answer returned before complete IPv4 bypass publication");
    generation = 1U;
    publishAllowed = false;
    expect(rcode(controller.answer(query("api.ipify.org"), now)) == 2U && published.size() == 2U &&
        controller.learnedPrefixes().size() == 2U, "new CDN answer escaped failed route/WFP ACK");
    publishAllowed = true;
    const auto changed = controller.answer(query("api.ipify.org"), now);
    expect(rcode(changed) == 0U && published.size() == 3U && published == controller.learnedPrefixes() &&
        published.back().address.bytes[0] == 104U, "changed resolver answer did not add actual curl destination");
    const auto calls = backend->calls;
    for (const auto type : {28U, 5U, 64U, 65U, 255U}) {
        const auto suppressed = controller.answer(query("api.ipify.org", type), now);
        expect(rcode(suppressed) == 0U && suppressed[7] == 0U && backend->calls == calls,
            "unsupported Exclude family/hint escaped route authority");
    }
    controller.refresh(now + std::chrono::seconds(1));
    expect(backend->calls == calls + 1U, "observed answer TTL refresh missing");
    expect(controller.setDomains({"replacement.test"}, true) && controller.learnedPrefixes().empty(),
        "removed Exclude domain retained bypass authority for a later answer");
}
void numericDiagnosticsIdentifyEveryGateAndRemainBounded()
{
    auto backend = std::make_shared<Backend>();
    std::vector<WindowsInverseDnsDiagnostic> diagnostics;
    bool published = false;
    WindowsInverseDnsController controller(backend, [&](const auto&) {
        if (!published) windowsInverseDnsSetPublicationFailure(29U, 5U);
        return published;
    }, [&](const auto& diagnostic) { diagnostics.push_back(diagnostic); });
    const auto now = WindowsInverseDnsTime(std::chrono::seconds(100));
    expect(controller.setDomains({"api.ipify.org"}, true), "diagnostic setup");
    expect(rcode(controller.answer(query("api.ipify.org"), now)) == 2U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::NoNetwork &&
        controller.lastDiagnostic().stage == 1U, "missing network gate invisible");
    controller.setNetwork(network());
    backend->status = {.stage = 6U, .error = 10013U, .resolver = 2U};
    backend->action = [](auto, bool) { return Bytes{}; };
    expect(rcode(controller.answer(query("api.ipify.org"), now)) == 2U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::UpstreamFailure &&
        controller.lastDiagnostic().exchange.error == 10013U && controller.lastDiagnostic().exchange.resolver == 2U &&
        controller.lastDiagnostic().upstreamRcode == 0xffffffffU, "upstream socket failure lost raw error or resolver");
    backend->status = {};
    backend->action = [](auto q, bool) { return base(q, 0U, 2U); };
    expect(rcode(controller.answer(query("api.ipify.org"), now)) == 2U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::UpstreamRcode &&
        controller.lastDiagnostic().upstreamRcode == 2U, "upstream SERVFAIL indistinguishable from local withholding");
    backend->action = [](auto q, bool) { return address(q); };
    expect(rcode(controller.answer(query("api.ipify.org"), now)) == 2U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::PublicationFailure &&
        controller.lastDiagnostic().stage == 4U && controller.lastDiagnostic().publicationStage == 29U &&
        controller.lastDiagnostic().publicationError == 5U && controller.lastDiagnostic().upstreamRcode == 0U,
        "WFP acknowledgement withholding lost publication stage");
    published = true;
    expect(rcode(controller.answer(query("api.ipify.org"), now)) == 0U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::Answered &&
        controller.lastDiagnostic().publicationStage == 20U && controller.lastDiagnostic().addressCount == 1U &&
        controller.lastDiagnostic().interfaceIndex == network().interfaceIndex,
        "successful guarded answer lacks binding/count evidence");
    for (unsigned i = 0U; i < 20U; ++i) (void)controller.answer(query("api.ipify.org"), now);
    expect(diagnostics.size() == 8U, "query diagnostics not rate limited");
    (void)controller.answer(query("api.ipify.org"), now + std::chrono::seconds(10));
    expect(diagnostics.size() == 9U && diagnostics.back().suppressedRecords == 17U,
        "bounded diagnostic window did not report dropped query count");
}
void nativeShapedEdnsAnswersAreAcceptedAndSanitized()
{
    auto backend = std::make_shared<Backend>();
    bool published = false;
    WindowsInverseDnsController controller(backend, [&](const auto& prefixes) { published = prefixes.size() == 2U; return published; });
    expect(controller.setDomains({"api.ipify.org"}, true), "EDNS setup"); controller.setNetwork(network());
    auto request = query("api.ipify.org"); request[11] = 1U;
    request.push_back(0U); put(request, 41U); put(request, 4096U); put32(request, 0U); put(request, 0U);
    backend->action = [](auto q, bool) {
        // A native server puts Answers immediately after the Question, before
        // its root-owned OPT. A query echo helper would put them after OPT.
        auto questionOnly = query(queryName(q));
        auto out = base(questionOnly, 2U);
        record(out, queryName(q), 1U, 20U, {8U, 6U, 112U, 0U});
        record(out, queryName(q), 1U, 20U, {8U, 47U, 69U, 0U});
        out[11] = 1U; out.push_back(0U); put(out, 41U); put(out, 4096U); put32(out, 0U); put(out, 0U);
        return out;
    };
    const auto answer = controller.answer(request, WindowsInverseDnsTime{});
    expect(rcode(answer) == 0U && published && answer[7] == 2U && answer[11] == 0U,
        "native EDNS OPT shape refused or leaked unguarded Additional data");
}
#ifdef _WIN32
void nativeLifecycleCleansMarkedRulesForBothDirectionsAndRetriesReload()
{
    struct Rule { std::wstring marker; std::string name; bool operator==(const Rule&) const = default; };
    for (const bool exclude : {false, true}) {
        std::vector<Rule> rules{{L"DevourInverseDnsV1", "stale-apex"}, {L"DevourInverseDnsV1", "stale-suffix"},
            {L"Foreign", "api.ipify.org"}, {L"DevourInverseDnsV1-foreign", "other.test"}};
        WindowsInverseDnsReloadFence reloadFence;
        unsigned reloads = 0U, updates = 0U;
        bool reloadAllowed = true;
        const auto ownedCount = [&] { return std::count_if(rules.begin(), rules.end(), [](const auto& r) {
            return windowsInverseDnsOwnsRule(r.marker);
        }); };
        const WindowsInverseDnsService::Operations operations{.updateRules = [&](const auto& domains) {
            ++updates; const auto before = rules;
            std::erase_if(rules, [](const auto& r) { return windowsInverseDnsOwnsRule(r.marker); });
            for (const auto& domain : domains) {
                rules.push_back({L"DevourInverseDnsV1", domain}); rules.push_back({L"DevourInverseDnsV1", "." + domain});
            }
            return reloadFence.afterRulesUpdate(before != rules, false, [&] { ++reloads; return reloadAllowed; });
        }};
        expect(WindowsInverseDnsService::cleanupOwnedRules(operations) && ownedCount() == 0 && rules.size() == 2U,
            "startup reconciliation left marked stale rules or removed foreign marker");
        auto backend = std::make_shared<Backend>();
        {
            WindowsInverseDnsService service(backend, [](const auto&) { return true; }, operations);
            service.setNetwork(network());
            expect(service.start({"api.ipify.org"}, exclude) && ownedCount() == 2U, "native lifecycle start failed");
            service.interruptAnswers();
            expect(service.stopAndDisarm() && ownedCount() == 0, "Stop retained marked rules");
            expect(service.authorizeAnswers(service.authorizationEpoch()), "fresh connection did not authorize DNS generation");
            expect(service.start({"api.ipify.org"}, exclude) && service.start({}, exclude) && ownedCount() == 0,
                "Off admission while disconnected retained DNS steering");
            expect(service.start({"api.ipify.org"}, exclude), "reload failure setup");
            reloadAllowed = false;
            const auto beforeReload = reloads;
            expect(!service.stopAndDisarm() && ownedCount() == 0 && reloads == beforeReload + 1U,
                "failed DNS reload falsely acknowledged successful Stop");
            reloadAllowed = true;
            expect(service.stopAndDisarm() && reloads == beforeReload + 2U,
                "committed deletion skipped retry of failed DNS policy/cache reload");
            expect(service.start({"api.ipify.org"}, exclude), "destructor setup");
        }
        expect(ownedCount() == 0 && rules.size() == 2U && updates >= 9U, "agent shutdown left owned DNS steering");
        WindowsInverseDnsReloadFence restarted;
        const auto beforeRestart = reloads;
        expect(restarted.afterRulesUpdate(false, true, [&] { ++reloads; return true; }) && reloads == beforeRestart + 1U,
            "service restart skipped DNS reload after possible commit-before-crash");
        expect(WindowsInverseDnsService::cleanupOwnedRules(operations) && ownedCount() == 0,
            "service restart recreated stale domain rules");
    }
}
void admittedNativeStartCannotUndoNewerStop()
{
    for (const bool exclude : {false, true}) {
        unsigned ownedRules = 0U, updates = 0U;
        bool interruptDuringPublication = true;
        WindowsInverseDnsService* running = nullptr;
        const WindowsInverseDnsService::Operations operations{.updateRules = [&](const auto& domains) {
            ++updates; ownedRules = static_cast<unsigned>(domains.size() * 2U);
            // Production Stop's signal is lock-free and may arrive after the
            // policy callback passed admission, while NRPT publication runs.
            if (!domains.empty() && interruptDuringPublication) running->interruptAnswers();
            return true;
        }};
        WindowsInverseDnsService service(std::make_shared<Backend>(), [](const auto&) { return true; }, operations);
        running = &service;
        expect(!service.start({"api.ipify.org"}, exclude) && ownedRules == 0U && updates == 2U,
            "an admitted old start rearmed DNS after Stop interruption");
        expect(!service.start({"api.ipify.org"}, exclude) && updates == 2U,
            "network polling reauthorized interrupted DNS generation");
        const auto oldAuthorization = service.authorizationEpoch();
        service.interruptAnswers();
        expect(!service.authorizeAnswers(oldAuthorization), "stale Connect authorization undid a newer Stop");
        interruptDuringPublication = false;
        expect(service.authorizeAnswers(service.authorizationEpoch()) && service.start({"api.ipify.org"}, exclude) && ownedRules == 2U,
            "fresh admitted Connect could not start a new DNS generation");
        expect(service.stopAndDisarm() && ownedRules == 0U, "final Stop left DNS authority");
    }
}
#endif
} // namespace
int main()
{
    try {
        lifecycleAndTtl(); errorsAndFallback(); cname(); negativeTtlAndCapacity(); additionalAddresses(); primesBothFamilies(); bindingIdentityAndDomainLimit();
        excludedDomainsPublishEveryActualAnswerBeforeReturning();
        numericDiagnosticsIdentifyEveryGateAndRemainBounded(); nativeShapedEdnsAnswersAreAcceptedAndSanitized();
#ifdef _WIN32
        nativeLifecycleCleansMarkedRulesForBothDirectionsAndRetriesReload();
        admittedNativeStartCannotUndoNewerStop();
#endif
        std::cout << "[PASS] inverse DNS: suffix/IPv4/IPv6/order/TTL/down/reconnect/NXDOMAIN/SOA/CNAME/TCP/errors/capacity\n"; return 0;
    } catch (const std::exception& error) { std::cerr << "[FAIL] " << error.what() << '\n'; return 1; }
}
