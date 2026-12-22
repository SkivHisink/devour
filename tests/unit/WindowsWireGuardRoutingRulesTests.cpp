#include "agent/windows/WindowsWireGuardRoutingRules.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {
using namespace devour::agent;
using Action = RoutingRuleAction;
using Network = RoutingRuleNetwork;
using Family = WireGuardAddressFamily;

void expect(const bool condition, const char* message)
{
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(EXIT_FAILURE); }
}

WireGuardIpAddress v4(const std::uint8_t a, const std::uint8_t b, const std::uint8_t c, const std::uint8_t d)
{
    return {Family::Ipv4, {a, b, c, d}};
}

void connectionRoutingEngineMatchesCapture()
{
    const auto* wg = findProtocolDescriptor("wg_adaptive");
    const auto* awg = findProtocolDescriptor("amneziawg");
    const auto* hysteria = findProtocolDescriptor("hysteria2");
    const auto* openVpn = findProtocolDescriptor("openvpn");
    expect(wg && awg && hysteria && openVpn, "required protocol fixtures are missing");
    expect(windowsConnectionRoutingRulesEngine(*wg, false, false) == ProtocolEngineKind::WireGuard &&
        windowsConnectionRoutingRulesEngine(*awg, false, false) == ProtocolEngineKind::AmneziaWireGuard,
        "native protocols lost their native rules when application split is off");
    expect(windowsConnectionRoutingRulesEngine(*wg, true, false) == ProtocolEngineKind::XrayReality &&
        windowsConnectionRoutingRulesEngine(*awg, true, false) == ProtocolEngineKind::XrayReality,
        "application-split connection chose native routes instead of Xray capture");
    expect(!windowsConnectionRoutingRulesEngine(*hysteria, false, false) &&
        !windowsConnectionRoutingRulesEngine(*hysteria, true, false) &&
        windowsConnectionRoutingRulesEngine(*hysteria, true, true) == ProtocolEngineKind::XrayReality,
        "Hysteria2 rules did not require their capture capability");
    expect(!windowsConnectionRoutingRulesEngine(*openVpn, false, true),
        "OpenVPN bypassed routing-rule protocol admission");
}

bool contains(const std::vector<WireGuardIpPrefix>& prefixes, const WireGuardIpAddress& address)
{
    return std::ranges::any_of(prefixes, [&](const auto& prefix) {
        return windowsWireGuardRoutingPrefixContains(prefix, address);
    });
}

bool contains(const std::vector<WindowsRoutingRuleBlock>& blocks, const WireGuardIpAddress& address,
    const Network network = Network::Any)
{
    return std::ranges::any_of(blocks, [&](const auto& block) {
        return block.network == network && windowsWireGuardRoutingPrefixContains(block.prefix, address);
    });
}

void orderedNetworkBlocks()
{
    const auto allowed = v4(203, 0, 113, 8);
    const auto restricted = v4(203, 0, 113, 7);
    const WireGuardIpAddress ipv6{Family::Ipv6, {0x20, 0x01, 0x0d, 0xb8}};
    auto policy = SplitTunnelPolicy{.routingRulesEnabled = true, .routingRules = {
        {.action = Action::Block, .domains = {"full:tcp.example"}, .ips = {"203.0.113.7"},
            .network = Network::Tcp},
        {.action = Action::Direct, .domains = {"domain:example"}, .ips = {"203.0.113.0/24"}},
        {.action = Action::Block, .domains = {"full:tcp.example", "full:udp.test"},
            .ips = {"203.0.113.0/24", "2001:db8::/32"}, .network = Network::Udp},
    }};
    const auto rules = WindowsWireGuardRoutingRules::compile(policy, {});
    expect(rules && contains(rules->direct(), restricted) && !contains(rules->blocked(), restricted) &&
        contains(rules->blocked(), restricted, Network::Tcp) && !contains(rules->blocked(), allowed, Network::Tcp) &&
        !contains(rules->blocked(), restricted, Network::Udp), "transport-specific IP first match without widening");
    expect(rules->addressAction(restricted, Network::Tcp) == Action::Block &&
        rules->addressAction(restricted, Network::Udp) == Action::Direct &&
        rules->addressAction(ipv6, Network::Udp) == Action::Block &&
        rules->addressAction(ipv6, Network::Tcp) == Action::Proxy, "distinct transport and address families");
    const auto tcp = rules->domainDecision("tcp.example");
    const auto udp = rules->domainDecision("udp.test");
    expect(tcp.action == Action::Direct && tcp.blockTcp && !tcp.blockUdp &&
        !udp.action && udp.blockUdp && !udp.blockTcp, "transport-specific name first match and numeric fallback");
    auto mapped = policy;
    mapped.routingRules = {{.action = Action::Block, .ips = {"::ffff:cb00:7107"}, .network = Network::Tcp}};
    const auto normalized = WindowsWireGuardRoutingRules::compile(mapped, {});
    expect(normalized && normalized->addressAction(restricted, Network::Tcp) == Action::Block &&
        normalized->addressAction(restricted, Network::Udp) == Action::Proxy,
        "numeric mapped IPv4 was not projected onto the native IPv4 transport");

    for (const auto action : {Action::Proxy, Action::Direct}) {
        policy.routingRules.front().action = action;
        expect(!windowsWireGuardRoutingRuleNetworksSupported(policy) &&
            !WindowsWireGuardRoutingRules::compile(policy, {}), "transport-specific forwarding refused by compiler");
    }
}

void orderedNumericRules()
{
    const auto proxy = v4(203, 0, 113, 7);
    const auto direct = v4(203, 0, 113, 8);
    const auto blocked = v4(203, 0, 113, 140);
    const auto unselected = v4(203, 0, 112, 7);
    SplitTunnelPolicy policy{.routingRulesEnabled = true,
        .routingRules = {
            {.action = Action::Proxy, .ips = {"203.0.113.7"}},
            {.action = Action::Direct, .ips = {"203.0.113.0/25"}},
            {.action = Action::Block, .ips = {"203.0.113.0/24"}},
            {.action = Action::Direct, .ips = {"203.0.113.140"}},
        }};
    const auto rules = WindowsWireGuardRoutingRules::compile(policy, {});
    expect(rules.has_value() && !rules->needsDns(), "numeric selectors compile without geo assets or DNS");
    expect(rules->addressAction(proxy) == Action::Proxy && contains(rules->proxy(), proxy) &&
        !contains(rules->direct(), proxy) && !contains(rules->blocked(), proxy), "first narrow Proxy carves broad Direct and Block");
    expect(rules->addressAction(direct) == Action::Direct && contains(rules->direct(), direct) &&
        !contains(rules->blocked(), direct), "first broad Direct carves later Block");
    expect(rules->addressAction(blocked) == Action::Block && contains(rules->blocked(), blocked) &&
        !contains(rules->direct(), blocked), "first broad Block defeats later narrow Direct");
    expect(rules->addressAction(unselected) == Action::Proxy && !contains(rules->proxy(), unselected),
        "unmatched Proxy uses existing tunnel capture");
    std::ranges::reverse(policy.routingRules);
    const auto reversed = WindowsWireGuardRoutingRules::compile(policy, {});
    expect(reversed && reversed->addressAction(blocked) == Action::Direct && reversed->addressAction(proxy) == Action::Block,
        "reordering changes results even against longest-prefix preference");
}

void finalActionAndIpv6()
{
    const WireGuardIpAddress direct6{Family::Ipv6, {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02}};
    const WireGuardIpAddress proxy6{Family::Ipv6, {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x03}};
    const WireGuardIpAddress blocked6{Family::Ipv6, {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x04}};
    const WireGuardIpAddress unrelated6{Family::Ipv6, {0x26, 0x06, 0x47, 0x00}};
    const WireGuardIpAddress loopback6{Family::Ipv6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    const auto policy = SplitTunnelPolicy{.routingRulesEnabled = true, .routingFinal = Action::Direct,
        .routingRules = {
            {.action = Action::Direct, .ips = {"2001:db8:2::/48"}},
            {.action = Action::Proxy, .ips = {"2001:db8:3::/48", "8.8.8.0/24"}},
            {.action = Action::Block, .ips = {"2001:db8:4::"}},
        }};
    const auto rules = WindowsWireGuardRoutingRules::compile(policy, {});
    expect(rules.has_value(), "dual-stack final Direct policy compiled");
    expect(rules->addressAction(direct6) == Action::Block && contains(rules->blocked(), direct6), "IPv6 Direct fails closed");
    expect(rules->addressAction(proxy6) == Action::Proxy && contains(rules->proxy(), proxy6) &&
        !contains(rules->blocked(), proxy6), "explicit IPv6 Proxy survives Direct final");
    expect(rules->addressAction(blocked6) == Action::Block && contains(rules->blocked(), blocked6), "IPv6 address block");
    expect(rules->addressAction(unrelated6) == Action::Block && contains(rules->blocked(), unrelated6), "IPv6 final Direct is Block");
    expect(rules->addressAction(v4(8, 8, 8, 8)) == Action::Proxy && !contains(rules->direct(), v4(8, 8, 8, 8)),
        "IPv4 Proxy beats final Direct");
    expect(rules->addressAction(v4(1, 1, 1, 1)) == Action::Direct && contains(rules->direct(), v4(1, 1, 1, 1)),
        "IPv4 final complement has a route");
    const auto lan = v4(192, 168, 77, 66);
    expect(rules->addressAction(lan) == Action::Direct && !contains(rules->direct(), lan) &&
        !contains(rules->blocked(), lan), "implicit LAN must keep its ordinary on-link route");
    expect(std::ranges::all_of(rules->direct(), [](const auto& prefix) {
        return prefix.address.family == Family::Ipv4 && prefix.prefixLength >= 2U;
    }), "Direct prefixes always outrank full tunnel halves");
    expect(!contains(rules->direct(), v4(127, 0, 0, 1)) && !contains(rules->direct(), v4(255, 255, 255, 255)) &&
        !contains(rules->blocked(), loopback6), "locally owned infrastructure excluded from route and filter projection");

    auto explicitInfrastructureBlock = policy;
    explicitInfrastructureBlock.routingRules.insert(explicitInfrastructureBlock.routingRules.begin(),
        {.action = Action::Block, .ips = {"127.0.0.1", "::1", "224.0.0.0/4"}});
    const auto infrastructure = WindowsWireGuardRoutingRules::compile(explicitInfrastructureBlock, {});
    expect(infrastructure && contains(infrastructure->blocked(), v4(127, 0, 0, 1)) &&
        contains(infrastructure->blocked(), loopback6) && contains(infrastructure->blocked(), v4(224, 0, 0, 251)),
        "explicit Block is retained for local infrastructure");
    auto proxyFinal = SplitTunnelPolicy{.routingRulesEnabled = true};
    const auto proxy = WindowsWireGuardRoutingRules::compile(proxyFinal, {});
    expect(proxy && proxy->addressAction(lan) == Action::Direct && !contains(proxy->proxy(), lan),
        "final Proxy captured LAN by default");
    proxyFinal.routingRules = {{.action = Action::Block, .ips = {"192.168.77.66"}}};
    const auto block = WindowsWireGuardRoutingRules::compile(proxyFinal, {});
    expect(block && block->addressAction(lan) == Action::Block && contains(block->blocked(), lan),
        "explicit LAN Block lost to fallback");
}

void domainMatchers()
{
    const auto policy = SplitTunnelPolicy{.routingRulesEnabled = true,
        .routingRules = {
            {.action = Action::Direct, .ips = {"203.0.113.0/24"}},
            {.action = Action::Proxy, .domains = {"full:x.example"}},
            {.action = Action::Block, .domains = {"domain:example"}},
            {.action = Action::Direct, .domains = {"keyword:news"}},
            {.action = Action::Block, .domains = {"regexp:^blocked[0-9]+\\.test$"}},
        }};
    const auto rules = WindowsWireGuardRoutingRules::compile(policy, {});
    expect(rules && rules->needsDns(), "name rules request DNS steering");
    expect(rules->domainDecision("X.Example.").action == Action::Proxy, "first full name matcher overrides suffix including case and trailing dot");
    expect(rules->domainDecision("www.x.example").action == Action::Block && rules->domainDecision("example").action == Action::Block &&
        !rules->domainDecision("badexample").action, "suffix only matches exact labels and apex");
    expect(rules->domainDecision("goodnews.test").action == Action::Direct, "keyword matcher searches within labels");
    expect(rules->domainDecision("blocked27.test").action == Action::Block && !rules->domainDecision("unblocked27.test").action,
        "regexp matcher uses bounded native evaluation and anchors");
    expect(rules->resolvedDecision(rules->matchName("x.example"), v4(203, 0, 113, 7)).action == Action::Direct &&
        rules->resolvedDecision(rules->matchName("x.example"), v4(203, 0, 112, 7)).action == Action::Proxy,
        "a resolved name uses the numeric rule only when its answer matches the earlier prefix");
    auto invalid = policy;
    invalid.routingRules.back().domains = {"regexp:["};
    expect(!WindowsWireGuardRoutingRules::compile(invalid, {}), "invalid regex refuses the policy");
}

void orderedResolvedRules()
{
    const auto address = v4(11, 55, 66, 9);
    for (const auto& actions : {std::pair{Action::Proxy, Action::Direct}, std::pair{Action::Direct, Action::Proxy},
            std::pair{Action::Block, Action::Direct}, std::pair{Action::Direct, Action::Block}}) {
        SplitTunnelPolicy policy{.routingRulesEnabled = true, .routingRules = {
            {.action = actions.first, .ips = {"11.55.66.0/24"}},
            {.action = actions.second, .domains = {"full:files.example"}},
        }};
        const auto numericFirst = WindowsWireGuardRoutingRules::compile(policy, {});
        expect(numericFirst && numericFirst->resolvedDecision(numericFirst->matchName("files.example"), address).action ==
            actions.first, "earlier address selector did not win over matching name");
        std::ranges::reverse(policy.routingRules);
        const auto nameFirst = WindowsWireGuardRoutingRules::compile(policy, {});
        expect(nameFirst && nameFirst->resolvedDecision(nameFirst->matchName("files.example"), address).action ==
            (actions.first == Action::Block ? Action::Block : actions.second),
            "earlier name selector did not win over forwarding address rule, or overrode an address block");
    }
    SplitTunnelPolicy qualified{.routingRulesEnabled = true, .routingRules = {
        {.action = Action::Block, .domains = {"full:files.example"}, .network = Network::Tcp},
        {.action = Action::Direct, .ips = {"11.55.66.0/24"}},
    }};
    const auto first = WindowsWireGuardRoutingRules::compile(qualified, {});
    expect(first && first->resolvedDecision(first->matchName("files.example"), address).blockTcp,
        "earlier qualified TCP block was lost");
    std::ranges::reverse(qualified.routingRules);
    const auto second = WindowsWireGuardRoutingRules::compile(qualified, {});
    expect(second && !second->resolvedDecision(second->matchName("files.example"), address).blockTcp,
        "later qualified TCP block overrode the earlier address rule");
}

void bundledGeodata(const std::filesystem::path& assets)
{
    const auto policy = SplitTunnelPolicy{.routingRulesEnabled = true,
        .routingRules = {
            {.action = Action::Direct, .ips = {"geoip:ru"}},
            {.action = Action::Proxy, .domains = {"geosite:google"}},
            {.action = Action::Block, .domains = {"geosite:category-ru"}},
        }};
    const auto rules = WindowsWireGuardRoutingRules::compile(policy, assets, true);
    expect(rules && rules->needsDns(), "same SHA-256-pinned bundled assets compile for both matcher types");
    expect(rules->addressAction(v4(77, 88, 8, 8)) == Action::Direct && rules->addressAction(v4(8, 8, 8, 8)) == Action::Proxy,
        "country expansion matches Russian IPv4 and preserves default elsewhere");
    expect(rules->addressAction({Family::Ipv6, {0x2a, 0x02, 0x06, 0xb8}}) == Action::Block,
        "country IPv6 expansion fails closed for Direct");
    expect(rules->domainDecision("www.google.com").action == Action::Proxy && rules->domainDecision("www.vk.com").action == Action::Block,
        "bundled geosite suffix actions");

    auto filtered = policy;
    filtered.routingRules = {{.action = Action::Block, .domains = {"geosite:google@ads"}},
        {.action = Action::Proxy, .domains = {"geosite:google@cn"}},
        {.action = Action::Direct, .ips = {"geoip:!private"}}};
    const auto attributes = WindowsWireGuardRoutingRules::compile(filtered, assets, true);
    expect(attributes && attributes->domainDecision("google-analytics.com").action == Action::Block &&
        !attributes->domainDecision("www.google.com").action, "geosite attribute matches key, including exact data exclusions");
    expect(attributes->domainDecision("r123---sn-ni5abcde.googlevideo.com").action == Action::Proxy &&
        !attributes->domainDecision("r123---sn-mi5abcde.googlevideo.com").action, "bundled geosite regexp");
    expect(attributes->addressAction(v4(10, 1, 2, 3)) == Action::Direct &&
        !contains(attributes->direct(), v4(10, 1, 2, 3)) &&
        attributes->addressAction(v4(8, 8, 8, 8)) == Action::Direct, "negated geoip includes the complement");
    expect(!WindowsWireGuardRoutingRules::compile(policy, assets / L"missing", true), "missing assets refuse selected geo policy");
}

void bounds(const std::filesystem::path& assets)
{
    auto policy = SplitTunnelPolicy{.routingRulesEnabled = true};
    policy.routingRules.resize(MaximumRoutingRules + 1U, {.action = Action::Block, .ips = {"203.0.113.7"}});
    expect(!WindowsWireGuardRoutingRules::compile(policy, assets), "base rule count bound");

    policy.routingRules = {{.action = Action::Block, .ips = {"geoip:us"}}};
    expect(!WindowsWireGuardRoutingRules::compile(policy, assets), "expanded IP count bound");
    policy.routingRules = {{.action = Action::Block, .ips = {"geoip:ca"}}};
    expect(!WindowsWireGuardRoutingRules::compile(policy, assets), "projected IPv4 selector count bound");
    policy.routingRules = {{.action = Action::Block, .domains = {"geosite:category-ads-all", "geosite:ru-blocked"}}};
    expect(!WindowsWireGuardRoutingRules::compile(policy, assets), "expanded domain count bound");

    policy.routingRules.clear();
    const auto overRegexLimit = MaximumWindowsWireGuardRoutingRegexps + 1U;
    for (std::size_t i = 0U; i < overRegexLimit; ++i) {
        if (i % MaximumRoutingRuleMatchers == 0U) policy.routingRules.push_back({.action = Action::Block});
        policy.routingRules.back().domains.push_back("regexp:^" + std::to_string(i) + "$");
    }
    expect(!WindowsWireGuardRoutingRules::compile(policy, assets), "regex execution budget enforced at admission");
}
} // namespace

int main(int argc, char** argv)
{
    expect(argc == 2, "bundled geo assets path required");
    const std::filesystem::path assets(argv[1]);
    connectionRoutingEngineMatchesCapture();
    orderedNumericRules();
    orderedNetworkBlocks();
    finalActionAndIpv6();
    domainMatchers();
    orderedResolvedRules();
    bundledGeodata(assets);
    bounds(assets);
    std::cout << "PASS: ordered WireGuard routing compilation, DNS selectors, pinned geodata and expansion bounds\n";
}
