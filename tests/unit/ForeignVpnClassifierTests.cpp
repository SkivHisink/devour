#include "app/ForeignVpnClassifier.h"
#include "CorpVpnRouteFixture.h"

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::app::foreignVpnInterface;
using devour::app::RasConnectionKind;
using devour::app::RouteInterface;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void virtualAdaptersAreForeign()
{
    // A tunnel of the official WireGuard client.
    expect(foreignVpnInterface({
               .type = devour::app::InterfaceTypePropVirtual,
               .alias = L"Corp",
               .description = L"WireGuard Tunnel",
           }),
        "WireGuard Tunnel adapter was not foreign");
}

void ipHttpsCarryingThePublicRouteIsForeign()
{
    // DirectAccess force tunnelling routes the internet through IP-HTTPS.
    expect(foreignVpnInterface({
               .type = devour::app::InterfaceTypeTunnel,
               .tunnelType = devour::app::TunnelTypeIpHttps,
               .alias = L"iphttpsinterface",
               .description = L"Microsoft IP-HTTPS Platform Interface",
           }),
        "IP-HTTPS on a public IPv6 best route was not foreign");
}

void ipv6TransitionTunnelsAreNotForeign()
{
    for (const auto tunnelType : {devour::app::TunnelTypeTeredo,
             devour::app::TunnelType6to4, devour::app::TunnelTypeIsatap}) {
        expect(!foreignVpnInterface({
                   .type = devour::app::InterfaceTypeTunnel,
                   .tunnelType = tunnelType,
                   .alias = L"Teredo Tunneling Pseudo-Interface",
                   .description = L"Teredo Tunneling Pseudo-Interface",
               }),
            "an IPv6 transition interface was taken for a VPN");
    }
}

void pppFollowsRasMetadata()
{
    RouteInterface ppp{
        .type = devour::app::InterfaceTypePpp,
        .alias = L"Office",
        .description = L"Office",
    };
    ppp.rasKind = RasConnectionKind::Vpn;
    expect(foreignVpnInterface(ppp), "RAS VPN connection was not foreign");
    ppp.rasKind = RasConnectionKind::Broadband;
    expect(!foreignVpnInterface(ppp), "PPPoE broadband was taken for a VPN");
    ppp.rasKind = RasConnectionKind::Unknown;
    expect(!foreignVpnInterface(ppp),
        "PPP without RAS metadata was vetoed by its type alone");
    ppp.alias = L"Office VPN";
    expect(foreignVpnInterface(ppp),
        "PPP without RAS metadata ignored an unmistakable name");
}

void ethernetIsForeignOnlyByVpnName()
{
    expect(foreignVpnInterface({
               .type = 6U,
               .description = L"TAP-Windows Adapter V9",
           }),
        "TAP adapter was not foreign");
    expect(!foreignVpnInterface({
               .type = 6U,
               .description = L"Hyper-V Virtual Ethernet Adapter",
           }),
        "Hyper-V switch was taken for a VPN");
    expect(!foreignVpnInterface({
               .type = 6U,
               .hardwareInterface = true,
               .description = L"Realtek VPN-capable PCIe GbE Family Controller",
           }),
        "a physical adapter was taken for a VPN");
}

void knownVpnAdaptersWithoutTheWordVpnAreForeign()
{
    for (const std::wstring_view description : {
             std::wstring_view{L"PANGP Virtual Ethernet Adapter (Secure)"},
             std::wstring_view{L"Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64"},
             std::wstring_view{L"Cisco Secure Client Virtual Miniport Adapter"},
             std::wstring_view{L"Juniper Network Connect Virtual Adapter"},
             std::wstring_view{L"Check Point Virtual Network Adapter For Endpoint"},
             std::wstring_view{L"SonicWall NetExtender Adapter"},
             std::wstring_view{L"NordLynx Adapter"},
             std::wstring_view{L"Mullvad Adapter"},
             std::wstring_view{L"Tailscale Adapter"},
             std::wstring_view{L"ZeroTier Virtual Port"},
         }) {
        expect(foreignVpnInterface({
                   .type = 6U,
                   .description = description,
               }),
            "a known VPN adapter was not foreign");
    }
    // The same names on a physical adapter never count.
    expect(!foreignVpnInterface({
               .type = 6U,
               .hardwareInterface = true,
               .description = L"PANGP Virtual Ethernet Adapter (Secure)",
           }),
        "a hardware interface was judged by its name");
    expect(foreignVpnInterface({
               .type = 6U,
               .description = L"LogMeIn Hamachi Virtual Ethernet Adapter",
           }),
        "a private mesh transport bypassed the common foreign-interface policy");
}

void capturedCorpVpnWinsTheProposedDevourRoutes()
{
    using namespace devour::app;
    auto routes = devour::test::corpVpnRouteClaims();
    expect(routes.size() == 63U && std::ranges::none_of(routes, [](const auto& route) { return route.prefixLength <= 1U; }),
        "the captured split-prefix fixture was replaced with synthetic defaults");
    routes.push_back({0U, 0U, 1U, 10U, false});
    const std::array<Ipv4RouteClaim, 2U> own{{{0U, 1U, 7U, 0U, false}, {0x80000000U, 1U, 7U, 0U, false}}};
    expect(fullIpv4ForeignVpn(routes, own) == 16U,
        "captured 63-row CorpVpn routes did not win LPM against proposed Devour /1 routes");
    expect(fullIpv4ForeignVpn(routes, own, 0x01010101U) == 16U,
        "excluding the real entry endpoint hid a broad foreign takeover");
    const auto selected = bestIpv4Route(routes, 0xac200101U);
    expect(selected && selected->interfaceId == 16U && selected->prefixLength == 11U,
        "Windows longest-prefix route ordering was replaced by metric-only ordering");
    expect(!publicIpv4Destination(0x0a090001U) && !publicIpv4Destination(0x64400001U) &&
        !publicIpv4Destination(0xa9fe0101U), "private/CGNAT/link-local entered the public control set");
}

void narrowForeignRoutesAndUnusedDefaultsDoNotBecomeGlobalRefusal()
{
    using namespace devour::app;
    std::vector<Ipv4RouteClaim> routes{{0U, 0U, 1U, 10U, false},
        {0x0a090000U, 24U, 2U, 0U, true}, {0x08080808U, 32U, 2U, 0U, true},
        {0x68100000U, 13U, 2U, 0U, true}};
    const std::array<Ipv4RouteClaim, 2U> own{{{0U, 1U, 7U, 0U, false}, {0x80000000U, 1U, 7U, 0U, false}}};
    expect(!fullIpv4ForeignVpn(routes, own), "MainPC/DNS/probe-target-only split routes caused a terminal refusal");
    routes = {{0U, 0U, 2U, 5U, true}};
    expect(!fullIpv4ForeignVpn(routes, own), "an overridden foreign default was treated as a payload takeover");
    routes.push_back({0U, 0U, 1U, 5U, false});
    expect(!bestIpv4Route(routes, 0x01010101U), "an equal-cost ambiguous route claimed positive foreign proof");
}

void globalIpv6TakeoverUsesTheSameLpmAndMetricPolicy()
{
    using namespace devour::app;
    const auto zero = ipv6Address({});
    const auto global = ipv6Address({0x2000U});
    std::vector<Ipv6RouteClaim> routes{{zero,0U,1U,10U,false}, {zero,0U,16U,5U,true}};
    expect(fullIpv6ForeignVpn(routes) == 16U, "preferred foreign IPv6 ::/0 was missed");
    const std::array<Ipv6RouteClaim,1U> proposed{{{zero,0U,7U,0U,false}}};
    expect(!fullIpv6ForeignVpn(routes, proposed), "a foreign ::/0 overridden by the actual own plan was a takeover");
    routes.back() = {global,3U,16U,1000U,true};
    expect(fullIpv6ForeignVpn(routes, proposed) == 16U,
        "public IPv6 2000::/3 lost LPM to an own ::/0 or required all 128-bit address space");
    routes.pop_back();
    routes.push_back({global,4U,16U,1000U,true});
    routes.push_back({ipv6Address({0x3000U}),4U,16U,1000U,true});
    expect(fullIpv6ForeignVpn(routes, proposed) == 16U,
        "composite public IPv6 coverage with ULA/link-local holes was missed");
    expect(fullIpv6ForeignVpn(routes, proposed, RepresentativePublicIpv6Destinations.front()) == 16U,
        "excluding the actual IPv6 entry endpoint hid a broad takeover");
    const std::array<Ipv6RouteClaim,1U> bypass{{{global,3U}}};
    expect(!fullIpv6ForeignVpn(routes, proposed, {}, bypass), "explicit IPv6 bypass prefixes counted toward a takeover");
    routes = {{zero,0U,1U,10U,false}, {ipv6Address({0x2001U,0x4860U}),32U,16U,0U,true}};
    expect(!fullIpv6ForeignVpn(routes), "a single foreign IPv6 probe /32 became a terminal full tunnel");
    expect(!publicIpv6Destination(ipv6Address({0xfc00U})) &&
        !publicIpv6Destination(ipv6Address({0xfe80U})) && !publicIpv6Destination(ipv6Address({0xff02U})),
        "local IPv6 addresses entered the global route proof");
}

void fullIpv4RouteProofIgnoresDnsAndSplitRoutes()
{
    using devour::app::Ipv4RouteClaim;
    using devour::app::fullIpv4ForeignVpn;
    std::vector<Ipv4RouteClaim> routes{{.network = 0U, .prefixLength = 0U,
        .interfaceId = 1U, .metric = 10U, .foreignVpn = false}};
    routes.push_back({.network = 0x08080808U, .prefixLength = 32U,
        .interfaceId = 2U, .metric = 0U, .foreignVpn = true});
    expect(!fullIpv4ForeignVpn(routes), "a DNS host route was treated as full VPN");
    routes.push_back({.network = 0x0a000000U, .prefixLength = 8U,
        .interfaceId = 2U, .metric = 0U, .foreignVpn = true});
    expect(!fullIpv4ForeignVpn(routes), "a corporate split route was treated as full VPN");
    routes.push_back({.network = 0U, .prefixLength = 0U,
        .interfaceId = 2U, .metric = 20U, .foreignVpn = true});
    expect(!fullIpv4ForeignVpn(routes), "unused higher-cost VPN default caused refusal");
    routes.back().metric = 5U;
    expect(fullIpv4ForeignVpn(routes) == 2U, "foreign best default was missed");
    routes.pop_back();
    routes.push_back({.network = 0U, .prefixLength = 1U,
        .interfaceId = 2U, .metric = 100U, .foreignVpn = true});
    expect(!fullIpv4ForeignVpn(routes), "half internet split was treated as full VPN");
    routes.push_back({.network = 0x80000000U, .prefixLength = 1U,
        .interfaceId = 2U, .metric = 100U, .foreignVpn = true});
    expect(fullIpv4ForeignVpn(routes) == 2U, "full split-default foreign VPN was missed");
    routes.push_back({.network = 0U, .prefixLength = 1U,
        .interfaceId = 1U, .metric = 10U, .foreignVpn = false});
    routes.push_back({.network = 0x80000000U, .prefixLength = 1U,
        .interfaceId = 1U, .metric = 10U, .foreignVpn = false});
    expect(!fullIpv4ForeignVpn(routes), "unused higher-cost split-default caused refusal");
    expect(foreignVpnInterface({.type = devour::app::InterfaceTypePropVirtual,
        .alias = L"Devour-foreign", .description = L"WireGuard Tunnel"}),
        "a Devour-looking name hid a foreign VPN adapter");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"exact CorpVpn capture wins proposed Devour routes", capturedCorpVpnWinsTheProposedDevourRoutes},
        {"narrow foreign targets and overridden defaults are not global refusal", narrowForeignRoutesAndUnusedDefaultsDoNotBecomeGlobalRefusal},
        {"IPv6 global takeover respects LPM plan and exclusions", globalIpv6TakeoverUsesTheSameLpmAndMetricPolicy},
        {"full IPv4 proof ignores DNS and corporate split routes", fullIpv4RouteProofIgnoresDnsAndSplitRoutes},
        {"virtual adapters are foreign", virtualAdaptersAreForeign},
        {"IP-HTTPS on the public route is foreign", ipHttpsCarryingThePublicRouteIsForeign},
        {"IPv6 transition tunnels are not foreign", ipv6TransitionTunnelsAreNotForeign},
        {"PPP follows RAS metadata", pppFollowsRasMetadata},
        {"Ethernet is foreign only by VPN name", ethernetIsForeignOnlyByVpnName},
        {"known VPN adapters without the word VPN", knownVpnAdaptersWithoutTheWordVpnAreForeign},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cout << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
