#include "agent/windows/WindowsLanDns.h"
#include "agent/windows/WindowsProfileDnsPolicy.h"
#include "agent/windows/WindowsDirectLanPolicy.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>

namespace {
using namespace devour::agent;

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

WireGuardIpAddress v4(const std::uint8_t a, const std::uint8_t b, const std::uint8_t c, const std::uint8_t d)
{
    return {.bytes = {a, b, c, d}};
}

// Model the documented most-specific NRPT namespace selection. The fixture
// exercises the exact rows produced by the native publisher without writing
// the host NRPT or contacting any of these resolvers.
std::wstring_view selectedServers(std::span<const WindowsProfileDnsRule> rules, std::wstring_view name)
{
    const WindowsProfileDnsRule* selected{};
    for (const auto& rule : rules) {
        const bool matches = rule.name == L"." || rule.name == name ||
            (rule.name.starts_with(L'.') && name.ends_with(rule.name));
        if (matches && (!selected || rule.name.size() > selected->name.size())) selected = &rule;
    }
    return selected ? selected->servers : std::wstring_view{};
}

void corporateLanDnsCase()
{
    constexpr std::uint64_t Ethernet5Luid = 200U;
    const std::array profile{v4(8, 8, 8, 8), v4(8, 8, 4, 4)};
    const std::array defaults{WireGuardIpPrefix{v4(0, 0, 0, 0), 0U},
        WireGuardIpPrefix{{.family = WireGuardAddressFamily::Ipv6}, 0U}};
    const std::array onLink{WireGuardIpPrefix{v4(192, 168, 77, 0), 24U}};
    const auto gateway = v4(192, 168, 77, 1);
    const auto source = v4(192, 168, 77, 140);
    const auto nativeAddress = [](const WireGuardIpAddress& ip) {
        SOCKADDR_INET address{};
        address.si_family = AF_INET;
        std::memcpy(&address.Ipv4.sin_addr, ip.bytes.data(), 4U);
        return address;
    };
    MIB_IF_ROW2 ethernet{};
    ethernet.InterfaceLuid.Value = Ethernet5Luid;
    ethernet.Type = IF_TYPE_ETHERNET_CSMACD;
    ethernet.OperStatus = IfOperStatusUp;
    ethernet.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    MIB_UNICASTIPADDRESS_ROW assigned{};
    assigned.InterfaceLuid.Value = Ethernet5Luid;
    assigned.Address = nativeAddress(source);
    assigned.OnLinkPrefixLength = 24U;
    assigned.DadState = IpDadStatePreferred;
    assigned.ValidLifetime = UINT32_MAX;
    MIB_IPFORWARD_ROW2 connected{};
    connected.InterfaceLuid.Value = Ethernet5Luid;
    connected.DestinationPrefix = {nativeAddress(onLink[0].address), 24U};
    connected.NextHop = nativeAddress(defaults[0].address);
    connected.ValidLifetime = UINT32_MAX;
    auto defaultRoute = connected;
    defaultRoute.DestinationPrefix = {nativeAddress(defaults[0].address), 0U};
    defaultRoute.NextHop = nativeAddress(gateway);
    const std::array physicalRoutes{connected, defaultRoute};
    const std::array<std::array<std::uint8_t, 16U>, 1> excluded{{{1U}}};
    const auto physical = makeWindowsDirectLanPolicy(std::span{&ethernet, 1U}, std::span{&assigned, 1U},
        physicalRoutes, Ethernet5Luid, excluded, WindowsRasConnectionKind::Unknown, true);
    expect(physical && std::ranges::equal(physical->prefixes, onLink),
        "Ethernet 5 must positively witness the assigned /24, with a separate default route through the gateway");
    const std::array search{std::wstring{L"example.local"}};
    const WindowsLanDnsBinding lan{.interfaceLuid = Ethernet5Luid, .interfaceIndex = 18U,
        .servers = {v4(192, 168, 77, 3), v4(192, 168, 77, 8)}, .sourceAddresses = {source},
        .namespaces = makeWindowsLanDnsNamespaces(L"example.local", search, L"example.local", search, physical->prefixes)};
    const std::array scoped{defaults[0], defaults[1], onLink[0]};
    const auto complement = wireGuardLanAllowedNetworks();
    using Reason = WindowsLanDnsReason;
    for (const auto& server : lan.servers) {
        expect(classifyWindowsLanDnsRoute(server, onLink, {defaults}, 24U, true, true) == Reason::Admitted,
            "a default-route profile shadowed the connected subnet");
        expect(classifyWindowsLanDnsRoute(server, onLink, {defaults, {}, false, true}, 24U, true, true) ==
            Reason::Admitted, "NoBlocking rules disabled on-link DNS");
        expect(classifyWindowsLanDnsRoute(server, onLink, {complement, {}, true}, 24U, true, true) ==
            Reason::Admitted, "Strict rejected an on-link server on a signed LAN-enabled profile");
        expect(classifyWindowsLanDnsRoute(server, onLink, {scoped}, 24U, true, true) == Reason::SignedTunnelRoute &&
            classifyWindowsLanDnsRoute(server, onLink, {scoped}, 0U, false, false) == Reason::SignedTunnelRoute,
            "an explicit tunnel subnet must refuse LAN DNS and identify the signed route");
        expect(classifyWindowsLanDnsRoute(server, onLink, {defaults}, 0U, false, false) ==
            Reason::DifferentInterface && classifyWindowsLanDnsRoute(server, onLink, {defaults}, 24U, true, false) ==
            Reason::PreferredSourceUnavailable, "an on-link prefix bypassed route or source proof");
        expect(classifyWindowsLanDnsRoute(server, onLink, {defaults, onLink}, 24U, true, true) ==
            Reason::RoutingRule, "an explicit block did not override the LAN DNS exception");
    }
    // An off-link resolver with a specific ordinary route through Ethernet 5
    // and next hop 192.168.77.1 can also use its preferred source.
    const auto routed = v4(192, 168, 11, 53);
    expect(classifyWindowsLanDnsRoute(routed, onLink, {defaults}, 24U, true, true) == Reason::Admitted &&
        classifyWindowsLanDnsRoute(routed, onLink, {complement, {}, true}, 24U, true, true) ==
            Reason::StrictOutsideLan &&
        classifyWindowsLanDnsRoute(routed, onLink, {complement, {}, true, true}, 24U, true, true) ==
            Reason::Admitted, "routed corporate DNS did not respect the underlay and Strict scope");

    const auto rows = makeWindowsProfileDnsRules(profile, std::span{&lan, 1U}, false);
    constexpr std::wstring_view controllers = L"192.168.77.3;192.168.77.8";
    expect(rows && rows->size() == 7U &&
        selectedServers(*rows, L"example.local") == controllers &&
        selectedServers(*rows, L"_ldap._tcp.dc._msdcs.example.local") == controllers &&
        selectedServers(*rows, L"140.77.168.192.in-addr.arpa") == controllers &&
        selectedServers(*rows, L"example.com") == L"8.8.8.8;8.8.4.4" &&
        std::ranges::any_of(*rows, [&](const auto& row) {
            return row.name == L"._msdcs.example.local" && row.servers == controllers;
        }), "owner-machine NRPT rows sent corporate, AD, reverse, or public DNS to the wrong resolver");
    const auto loopback = makeWindowsProfileDnsRules(profile, std::span{&lan, 1U}, true);
    expect(loopback && loopback->size() == rows->size() && selectedServers(*loopback, L"example.local") == L"127.0.0.1" &&
        selectedServers(*loopback, L"example.com") == L"127.0.0.1", "rules mode did not hand DNS to the agent");
    const std::array callers{WindowsWfpLanDnsCaller{{1U}, {2U}}};
    const auto filters = makeWindowsWfpLanDnsPermits(lan, callers);
    expect(filters && filters->size() == 8U && std::ranges::all_of(*filters, [&](const auto& filter) {
        return filter.scopeLuid == Ethernet5Luid && filter.action == WindowsWfpGuardAction::Permit;
    }), "owner-machine WFP exceptions lost either DNS protocol or the underlay LUID");
}
} // namespace

int main()
{
    try {
        corporateLanDnsCase();
        const std::array profile{v4(192, 0, 2, 53), v4(192, 0, 2, 54)};
        const std::array lan{WindowsLanDnsBinding{
            .interfaceLuid = 200U, .interfaceIndex = 18U,
            .servers = {v4(10, 31, 4, 3), v4(10, 31, 4, 8)}, .sourceAddresses = {v4(10, 31, 4, 100)},
            .namespaces = {"hq.example", "31.10.in-addr.arpa"}}};
        const auto off = makeWindowsProfileDnsRules(profile, lan, false);
        expect(off.has_value() && off->size() == 5U, "root plus the exact and suffix LAN rows");
        expect(selectedServers(*off, L"hq.example") == L"10.31.4.3;10.31.4.8", "LAN apex uses both assigned resolvers");
        expect(selectedServers(*off, L"_ldap._tcp.dc._msdcs.hq.example") == L"10.31.4.3;10.31.4.8",
            "AD SRV matches the LAN namespace");
        expect(selectedServers(*off, L"server.hq.example") == L"10.31.4.3;10.31.4.8",
            "a single label expanded by the OS suffix pipeline uses LAN DNS");
        expect(selectedServers(*off, L"220.4.31.10.in-addr.arpa") == L"10.31.4.3;10.31.4.8",
            "on-link PTR uses LAN DNS");
        expect(selectedServers(*off, L"nonexistent.hq.example.test") == L"192.0.2.53;192.0.2.54",
            "public NXDOMAIN has no blocked LAN resolver candidate in the NRPT projection");
        expect(selectedServers(*off, L"nonexistent.not-hq.example") == L"192.0.2.53;192.0.2.54",
            "LAN suffix matching requires a label boundary");

        for (unsigned cycle = 0U; cycle < 6U; ++cycle) {
            const auto on = makeWindowsProfileDnsRules(profile, lan, true);
            expect(on && on->size() == 5U && selectedServers(*on, L"server.hq.example") == L"127.0.0.1" &&
                selectedServers(*on, L"public.example") == L"127.0.0.1",
                "healthy routing DNS owns root and preserves the LAN suffix rules used for devolution");
            expect(makeWindowsProfileDnsRules(profile, lan, false) == off,
                "profile restoration is identical after every rules cycle");
        }

        auto changed = lan;
        changed[0].interfaceLuid = 201U;
        changed[0].interfaceIndex = 19U;
        changed[0].namespaces = {"branch.example"};
        changed[0].servers = {v4(10, 42, 1, 8)};
        const auto replacement = makeWindowsProfileDnsRules(profile, changed, false);
        expect(replacement && replacement->size() == 3U, "network change replaces the desired rows");
        expect(selectedServers(*replacement, L"server.hq.example") == L"192.0.2.53;192.0.2.54",
            "no stale LAN namespace after network change");
        expect(selectedServers(*replacement, L"server.branch.example") == L"10.42.1.8",
            "new namespace and resolver used together");

        const auto promoted = makeWindowsProfileDnsRules(std::array{v4(192, 0, 2, 55)}, changed, false);
        expect(promoted && selectedServers(*promoted, L"public.example") == L"192.0.2.55" &&
            selectedServers(*promoted, L"server.branch.example") == L"10.42.1.8",
            "reserve promotion replaces root and retains the current LAN rule");

        const std::array competing{lan[0], changed[0], lan[0]};
        const auto deduplicated = makeWindowsProfileDnsRules(profile, competing, false);
        expect(deduplicated && deduplicated->size() == 7U, "one exact and suffix rule per distinct LAN namespace");

        changed[0].servers = {{WireGuardAddressFamily::Ipv6, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53}}};
        const auto scoped = makeWindowsProfileDnsRules(profile, changed, false);
        expect(scoped && selectedServers(*scoped, L"server.branch.example") == L"fe80::53%19",
            "link-local resolver carries the selected interface scope");

        changed[0].namespaces = {"."};
        const auto invalid = WindowsProfileDnsPolicy::publish(profile, changed, false);
        expect(!invalid && invalid.stage == WindowsProfileDnsStage::InvalidBinding && invalid.error != 0U,
            "LAN cannot claim the root or publish an invalid projection");
        expect(windowsOwnsProfileDnsRule(L"DevourProfileDnsV1") &&
            !windowsOwnsProfileDnsRule(L"DevourProfileDnsV1-foreign") &&
            !windowsOwnsProfileDnsRule(L"DevourInverseDnsV1"), "cleanup owns only the exact profile DNS marker");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
