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
    const auto beforeProbe = diagnostics.size();
    (void)controller.answer(query("api.ipify.org"), now, false, true);
    expect(diagnostics.size() == beforeProbe &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::Answered, "healthy own probe was logged");
    backend->action = [](auto, bool) { return Bytes{}; };
    (void)controller.answer(query("api.ipify.org"), now, false, true);
    expect(diagnostics.size() == beforeProbe + 1U, "failed own probe was not logged");
    backend->action = [](auto q, bool) { return address(q); };
    for (unsigned i = 0U; i < 19U; ++i) (void)controller.answer(query("api.ipify.org"), now);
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
void routingAnswersPublishOriginalNameAndSanitizeRecords()
{
    auto backend = std::make_shared<Backend>();
    std::string publishedName;
    std::vector<WireGuardIpPrefix> publishedHosts;
    unsigned publications = 0U;
    bool allow = false;
    WindowsInverseDnsController controller(backend, {}, {}, [&](const auto name, const auto hosts, auto, auto, bool) {
        if (hosts.empty()) return true;
        ++publications;
        publishedName = name;
        publishedHosts.clear();
        for (const auto& host : hosts) publishedHosts.push_back(host.prefix);
        return allow;
    });
    const auto now = WindowsInverseDnsTime{};
    expect(controller.setRoutingRules(), "routing rules DNS mode refused");
    const auto request = query("Original.Unrelated.test");
    expect(controller.answer(request, now).empty() && backend->calls == 0U,
        "root DNS forwarded a query without an admitted tunnel");
    controller.setNetwork(network());
    backend->action = [](auto q, bool) {
        if (queryName(q) == "edge.other.test") return address(q, 30U, 24U);
        auto out = base(q);
        Bytes alias; name(alias, "edge.other.test");
        record(out, queryName(q), 5U, 50U, alias);
        out[11] = 2U;
        record(out, "edge.other.test", 1U, 20U, {192U, 0U, 2U, 11U});
        record(out, "unrelated.other.test", 1U, 20U, {192U, 0U, 2U, 12U});
        return out;
    };
    expect(rcode(controller.answer(request, now)) == 2U && publications == 1U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::PublicationFailure,
        "an unpublished routing answer escaped");
    allow = true;
    const auto response = controller.answer(request, now);
    expect(rcode(response) == 0U && response[7] == 2U && response[9] == 0U && response[11] == 0U &&
        publications == 2U && publishedName == "original.unrelated.test" && publishedHosts.size() == 1U &&
        publishedHosts.front().prefixLength == 32U && publishedHosts.front().address.bytes[3] == 24U &&
        backend->hosts.back() == "edge.other.test",
        "routing answer lost the original name, skipped CNAME verification, or exposed additional addresses");

    backend->action = [](auto q, bool) { return address(q); };
    const auto v6 = controller.answer(query("other.test", 28U), now);
    expect(rcode(v6) == 0U && v6[7] == 1U && publications == 3U && publishedHosts.size() == 1U &&
        publishedHosts.front().prefixLength == 128U, "IPv6 answer skipped routing publication");
    const auto exchanges = backend->calls;
    controller.refresh(now + std::chrono::hours(1));
    expect(backend->calls == exchanges && publications == 3U, "routing DNS made an unobserved background request");
    expect(controller.setDomains({"example.test"}) &&
        rcode(controller.answer(query("other.test"), now)) == 5U,
        "switch from routing mode left catch-all admission enabled");
}
void routingAliasesPreserveNegativeAnswers()
{
    auto backend = std::make_shared<Backend>();
    unsigned publications = 0U;
    WindowsInverseDnsController controller(backend, {}, {},
        [&](auto, const auto&, auto, auto, bool) { ++publications; return true; });
    expect(controller.setRoutingRules(), "routing rules DNS mode refused");
    controller.setNetwork(network());
    const auto now = WindowsInverseDnsTime{};
    const auto request = query("www.example.test");
    const auto verify = [&](unsigned terminalRcode, unsigned expectedRcode, bool includeAddress = false) {
        backend->hosts.clear();
        backend->action = [=](auto q, bool) {
            if (queryName(q) == "edge.other.test") {
                auto result = base(q, includeAddress ? 1U : 0U, terminalRcode);
                if (includeAddress) record(result, "edge.other.test", 1U, 30U, {192U, 0U, 2U, 1U});
                return result;
            }
            auto result = base(q);
            Bytes target;
            name(target, "edge.other.test");
            record(result, "www.example.test", 5U, 30U, target);
            return result;
        };
        const auto reply = controller.answer(request, now);
        expect(rcode(reply) == expectedRcode && reply.size() == request.size() && publications == 0U &&
            backend->hosts == std::vector<std::string>{"www.example.test", "edge.other.test"},
            "routing DNS changed a negative CNAME result or published an address for it");
    };
    verify(0U, 0U);
    verify(3U, 3U);
    verify(3U, 2U, true);
    verify(2U, 2U);
}
void routingDnsForwardsNonAddressRecordsAndObservesHints()
{
    const auto backend = std::make_shared<Backend>();
    std::vector<WireGuardIpPrefix> published;
    WindowsInverseDnsController controller(backend, {}, {}, [&](auto, const auto hosts, auto, auto, bool) {
        published.clear();
        for (const auto& host : hosts) published.push_back(host.prefix);
        return true;
    });
    expect(controller.setRoutingRules(), "routing DNS setup");
    controller.setNetwork(network());
    const auto now = WindowsInverseDnsTime{};
    const auto verify = [&](std::uint16_t type, const Bytes& data) {
        backend->action = [&](auto q, bool) {
            auto reply = base(q);
            record(reply, queryName(q), type, 30U, data);
            return reply;
        };
        const auto request = query("service.test", type);
        const auto reply = controller.answer(request, now);
        expect(rcode(reply) == 0U && reply[7] == 1U &&
            std::ranges::equal(std::span(reply).last(data.size()), data),
            "routing rules did not forward a non-address record");
    };
    verify(16U, {3U, 't', 'x', 't'});
    Bytes target; name(target, "target.test");
    verify(12U, target);
    Bytes mx; put(mx, 10U); mx.insert(mx.end(), target.begin(), target.end());
    verify(15U, mx);
    Bytes srv; put(srv, 0U); put(srv, 10U); put(srv, 443U);
    srv.insert(srv.end(), target.begin(), target.end());
    verify(33U, srv);
    Bytes hints{0U, 1U, 0U, 0U, 4U, 0U, 4U, 192U, 0U, 2U, 64U,
        0U, 6U, 0U, 16U, 0x20U, 0x01U, 0x0dU, 0xb8U};
    hints.resize(hints.size() + 12U, 0U);
    hints.back() = 65U;
    Bytes aliasMode;
    put(aliasMode, 0U);
    aliasMode.insert(aliasMode.end(), target.begin(), target.end());
    put(aliasMode, 4U); put(aliasMode, 4U);
    aliasMode.insert(aliasMode.end(), {192U, 0U, 2U, 65U});
    for (const auto type : {64U, 65U}) {
        published.clear();
        verify(type, hints);
        expect(published.size() == 2U && published.front().address.bytes[3] == 64U &&
            published.back().prefixLength == 128U && published.back().address.bytes.back() == 65U,
            "routing policy did not observe both service binding address hint families");
        published.clear();
        verify(type, aliasMode);
        expect(published.size() == 1U && published.front().address.bytes[3] == 65U,
            "routing policy did not observe an AliasMode address hint");
    }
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
void routingListenerStartsAndStopsWithoutPublishing()
{
    unsigned updates = 0U;
    const WindowsInverseDnsService::Operations operations{.updateRules = [&](const auto& domains) {
        ++updates;
        return domains.empty();
    }};
    WindowsInverseDnsService service(std::make_shared<Backend>(), {}, operations,
        [](const auto, const auto&, auto, auto, bool) { return true; });
    for (unsigned cycle = 0U; cycle < 6U; ++cycle) {
        service.setNetwork(network());
        expect(static_cast<bool>(service.startRoutingRules()), "routing listener did not restart after Stop");
        expect(service.stopRoutingRules() && updates == 0U, "routing listener touched NRPT directly");
    }
    service.interruptAnswers();
    const auto stopped = service.startRoutingRules();
    expect(!stopped && stopped.stage == WindowsInverseDnsStartStage::Interrupted && stopped.error != 0U,
        "listener start while explicitly interrupted lacked a typed failure");
}

void routingWatchdogRestoresAndRearms()
{
    WindowsRoutingDnsWatchdog watchdog;
    unsigned publishes = 0U, restores = 0U, retires = 0U;
    bool healthy = false, loopback = false, canRestore = true;
    const WindowsRoutingDnsWatchdog::Operations operations{
        [&] { ++restores; if (canRestore) loopback = false; return canRestore; }, [] { return true; },
        [&] { return healthy; }, [&] { ++publishes; loopback = true; return true; }, [&] { ++retires; }};
    const auto t = WindowsInverseDnsTime{};
    watchdog.poll(t, operations);
    expect(!loopback && !watchdog.active() && publishes == 0U && restores == 1U && retires == 1U,
        "failed self-test put loopback on the DNS path");
    healthy = true;
    watchdog.poll(t + std::chrono::seconds(3), operations);
    expect(loopback && watchdog.active() && publishes == 1U, "successful proof did not publish DNS");
    healthy = false;
    canRestore = false;
    watchdog.poll(t + std::chrono::seconds(6), operations);
    expect(!watchdog.active() && watchdog.needsRestore() && retires == 1U,
        "watchdog closed the listener before withdrawing loopback");
    canRestore = true;
    watchdog.poll(t + std::chrono::seconds(9), operations);
    expect(!loopback && !watchdog.active() && !watchdog.needsRestore() && retires >= 2U,
        "watchdog did not restore profile DNS after the stalled resolver");
    healthy = true;
    watchdog.poll(t + std::chrono::seconds(12), operations);
    expect(loopback && watchdog.active() && publishes == 2U, "healthy routing DNS did not re-arm");
}
#endif

void firstRoutingQueryAndLanTraffic()
{
    auto backend = std::make_shared<Backend>();
    unsigned publications = 0U;
    bool lanAddressCanBeDirect = true;
    WindowsInverseDnsController controller(backend, {}, {}, [&](auto, const auto hosts, auto, auto, bool) {
        ++publications;
        if (publications == 3U) lanAddressCanBeDirect = hosts.front().allowDirect;
        return true;
    });
    expect(controller.setRoutingRules(), "routing mode setup failed");
    const auto now = WindowsInverseDnsTime{};
    const auto probe = windowsInverseDnsHealthQuery(10U);
    expect(controller.answer(probe, now).empty() && backend->calls == 0U &&
        controller.lastDiagnostic().reason == WindowsInverseDnsReason::NoNetwork,
        "first query before binding returned a cacheable refusal or forwarded");
    controller.setNetwork(network());
    expect(windowsInverseDnsHealthAnswer(probe, controller.answer(probe, now)) && publications == 1U,
        "normal UDP traffic stopped after first NoNetwork outcome");
    expect(windowsInverseDnsHealthAnswer(probe, controller.answer(probe, now, true)) && backend->tcpCalls == 1U,
        "TCP proof did not traverse real upstream TCP");
    expect(!windowsInverseDnsHealthAnswer(probe, base(probe, 0U, 3U)), "negative answer admitted the listener");
    const auto policyBlock = base(probe, 0U, 3U);
    constexpr auto denied = WindowsInverseDnsReason::PolicyDenied;
    expect(windowsInverseDnsHealthAnswer(probe, policyBlock, denied) &&
        !windowsInverseDnsHealthAnswer(windowsInverseDnsHealthQuery(11U), policyBlock, denied) &&
        !windowsInverseDnsHealthAnswer(probe, base(probe, 0U, 2U), denied),
        "blocked probe name did not require a matching local NXDOMAIN");

    WindowsInverseDnsNetwork lan{18U, {{.bytes = {192U, 168U, 77U, 3U}}, {.bytes = {192U, 168U, 77U, 8U}}},
        70U, {{.bytes = {192U, 168U, 77U, 140U}}}};
    controller.setLanNamespace(WindowsInverseDnsLanNamespace{lan,
        {"example.local", "_msdcs.example.local", "77.168.192.in-addr.arpa"}});
    backend->action = [](auto q, bool) {
        auto response = base(q);
        Bytes target; put(target, 0U); put(target, 100U); put(target, 389U); name(target, "dc1.example.local");
        record(response, queryName(q), 33U, 30U, target);
        return response;
    };
    const auto srv = query("_ldap._tcp.dc._msdcs.example.local", 33U);
    expect(controller.answer(srv, now) == backend->action(srv, false) && backend->seen == lan && publications == 2U,
        "LAN SRV was filtered or projected as an ordinary routing rule");
    backend->action = [](auto q, bool) { return address(q); };
    expect(rcode(controller.answer(query("manager.example.local"), now)) == 0U &&
        backend->seen == lan && publications == 3U && !lanAddressCanBeDirect,
        "overlapping routing domain overrode corporate DNS ownership");
    backend->action = [](auto q, bool) { return base(q, 0U, 3U); };
    const auto before = backend->calls;
    expect(rcode(controller.answer(query("example.local.invalid"), now)) == 3U && backend->seen == network() &&
        backend->calls == before + 1U, "public NXDOMAIN retried on LAN DNS");
    WindowsInverseDnsController conditionalBlock(backend, {}, {}, [](auto, auto, auto, auto, bool) { return true; },
        [](auto, const bool withoutAddress) { return withoutAddress; });
    expect(conditionalBlock.setRoutingRules(), "conditional name-block setup failed");
    conditionalBlock.setNetwork(network());
    const auto upstreamDenial = conditionalBlock.answer(probe, now);
    expect(!windowsInverseDnsHealthAnswer(probe, upstreamDenial, conditionalBlock.lastDiagnostic().reason),
        "upstream NXDOMAIN was marked as local when the name decision depended on its addresses");
}
void mixedLanAddressRepliesKeepUsableAnswers()
{
    auto backend = std::make_shared<Backend>();
    bool denyBoth = false;
    WindowsInverseDnsController controller(backend, {}, {}, [&](auto, const auto hosts, auto, auto, bool allowPartial) {
        expect(hosts.size() == 2U && allowPartial && std::ranges::none_of(hosts, [](const auto& host) {
            return host.allowDirect || host.allowProxy;
        }), "LAN address filtering lost its separate publication authority");
        if (denyBoth) return WindowsRoutingDnsPublication{WindowsRoutingDnsPublication::Status::Blocked};
        WindowsRoutingDnsPublication result{true};
        result.denied.push_back(hosts.front().prefix);
        return result;
    });
    expect(controller.setRoutingRules(), "routing rules DNS mode refused");
    controller.setNetwork(network());
    auto lan = network();
    lan.interfaceLuid = 70U;
    controller.setLanNamespace(WindowsInverseDnsLanNamespace{lan, {"example.local"}});
    backend->action = [](auto q, bool) {
        auto reply = address(q, 10U, 9U);
        const auto second = address(q, 10U, 10U);
        reply.insert(reply.end(), second.begin() + static_cast<std::ptrdiff_t>(q.size()), second.end());
        reply[7] = 2U;
        return reply;
    };
    for (const auto type : {1U, 28U}) {
        const auto request = query("manager.example.local", type);
        denyBoth = false;
        expect(controller.answer(request, {}) == address(request, 10U, 10U) && backend->seen == lan,
            "mixed LAN A/AAAA reply did not keep its allowed address");
        denyBoth = true;
        expect(controller.answer(request, {}) == base(request, 0U, 3U) &&
            controller.lastDiagnostic().reason == WindowsInverseDnsReason::PolicyDenied,
            "completely denied LAN A/AAAA reply did not return policy NXDOMAIN");
    }
}
void firefoxCanaryUsesLocalNegativeAnswerOnlyInRoutingMode()
{
    auto backend = std::make_shared<Backend>();
    unsigned publications = 0U;
    WindowsInverseDnsController controller(backend, [](const auto&) { return true; }, {},
        [&](auto, const auto&, auto, auto, bool) { ++publications; return true; });
    const auto now = WindowsInverseDnsTime{};
    controller.setNetwork(network());
    expect(controller.setRoutingRules(), "routing rules DNS mode refused");
    const auto checkCanary = [&](const Bytes& request, bool tcp) {
        expect(controller.answer(request, now, tcp) == base(request, 0U, 3U),
            "routing rules DNS did not return canary NXDOMAIN with the original question");
    };
    checkCanary(query("Use-Application-DNS.Net"), false);
    checkCanary(query("use-application-dns.net", 28U), true);
    checkCanary(query("use-application-dns.net", 65U), false);
    expect(backend->calls == 0U && publications == 0U, "canary escaped into upstream DNS or WFP publication");

    expect(rcode(controller.answer(query("sub.use-application-dns.net"), now)) == 0U && backend->calls == 1U,
        "canary must match the exact domain only");
    expect(controller.setDomains({"use-application-dns.net"}), "split DNS setup failed");
    expect(rcode(controller.answer(query("use-application-dns.net"), now)) == 0U && backend->calls == 2U,
        "ordinary split DNS applied the routing rules canary");
}
} // namespace
int main()
{
    try {
        firefoxCanaryUsesLocalNegativeAnswerOnlyInRoutingMode();
        lifecycleAndTtl(); errorsAndFallback(); cname(); negativeTtlAndCapacity(); additionalAddresses(); primesBothFamilies(); bindingIdentityAndDomainLimit();
        excludedDomainsPublishEveryActualAnswerBeforeReturning();
        numericDiagnosticsIdentifyEveryGateAndRemainBounded(); nativeShapedEdnsAnswersAreAcceptedAndSanitized();
        routingDnsForwardsNonAddressRecordsAndObservesHints();
        routingAnswersPublishOriginalNameAndSanitizeRecords();
        routingAliasesPreserveNegativeAnswers();
        firstRoutingQueryAndLanTraffic();
        mixedLanAddressRepliesKeepUsableAnswers();
#ifdef _WIN32
        nativeLifecycleCleansMarkedRulesForBothDirectionsAndRetriesReload();
        admittedNativeStartCannotUndoNewerStop();
        routingListenerStartsAndStopsWithoutPublishing();
        routingWatchdogRestoresAndRearms();
#endif
        std::cout << "[PASS] inverse DNS: suffix/IPv4/IPv6/order/TTL/down/reconnect/NXDOMAIN/SOA/CNAME/TCP/errors/capacity\n"; return 0;
    } catch (const std::exception& error) { std::cerr << "[FAIL] " << error.what() << '\n'; return 1; }
}
