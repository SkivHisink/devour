#include "agent/windows/WindowsManagedAwgNetworkObserver.h"
#include "agent/windows/WindowsInterfaceLookup.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "ManagedAwgTestFixtures.h"
#include <iostream>
#include <string_view>
using namespace devour::agent;
using namespace managed_awg_fixture;
namespace {
class LookupApi final : public IWindowsInterfaceLookupNativeApi {
public:
    WindowsInterfaceGuidConversion conversion{.status=87U};
    std::optional<std::vector<WindowsInterfaceIdentity>> rows{std::vector<WindowsInterfaceIdentity>{}};
    std::optional<WindowsInterfaceIdentity> row;
    unsigned calls{0U};
    WindowsInterfaceGuidConversion guidToLuid(const std::array<std::uint8_t,16U>&) noexcept override {
        ++calls; return conversion;
    }
    std::optional<std::vector<WindowsInterfaceIdentity>> interfaces() noexcept override {
        ++calls; return rows;
    }
    std::optional<WindowsInterfaceIdentity> interfaceForLuid(std::uint64_t) noexcept override {
        ++calls; return row;
    }
};
void lookupTests()
{
    std::array<std::uint8_t,16U> guid{}; guid[0]=1U;
    const WindowsInterfaceIdentity identity{.guid=guid,.luid=55U,.ifIndex=7U};
    LookupApi api;
    auto result=windowsLookupInterfaceGuid(guid,api);
    expect(result.reliable && !result.interfaceLuid,"87 with complete empty snapshot did not prove absence");
    api.rows=std::nullopt;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"87 with failed snapshot was accepted as absence");
    api.rows=std::vector<WindowsInterfaceIdentity>{identity}; api.row=identity;
    result=windowsLookupInterfaceGuid(guid,api);
    expect(result.reliable && result.interfaceLuid==55U,"87 snapshot match and independently checked row rejected");
    api.row=std::nullopt;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"snapshot match without GetIfEntry2 validation accepted");
    api.row=identity; api.row->guid[0]=2U;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"reused LUID with another GUID accepted");
    api.row=identity; api.row->ifIndex=8U;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"changed interface index accepted");
    api.row=identity; api.rows->push_back(identity);
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"duplicate snapshot identity accepted");
    api.rows=std::vector<WindowsInterfaceIdentity>{identity}; api.rows->front().luid=0U;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"malformed snapshot row accepted");
    api.rows=std::vector<WindowsInterfaceIdentity>{}; api.conversion.status=5U;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"access denied was treated as absence");
    api.conversion={.status=0U,.luid=55U}; api.row=identity;
    result=windowsLookupInterfaceGuid(guid,api);
    expect(result.reliable && result.interfaceLuid==55U,"normal conversion and identity check rejected");
    api.row=std::nullopt;
    result=windowsLookupInterfaceGuid(guid,api);
    expect(result.reliable && !result.interfaceLuid,
        "stale successful GUID conversion hid positive adapter absence in the complete snapshot");
    api.rows=std::nullopt;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,
        "stale successful conversion with unreadable snapshot became absence");
    api.rows=std::vector<WindowsInterfaceIdentity>{identity};
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,
        "stale successful conversion bypassed a live snapshot row without independent identity proof");
    api.rows=std::vector<WindowsInterfaceIdentity>{identity,identity};
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,
        "stale successful conversion accepted a contradictory snapshot");
    api.rows=std::vector<WindowsInterfaceIdentity>{};
    api.row=identity;
    api.conversion.luid=0U;
    expect(!windowsLookupInterfaceGuid(guid,api).reliable,"successful conversion with zero LUID accepted");
    const auto calls=api.calls;
    expect(!windowsLookupInterfaceGuid({},api).reliable && api.calls==calls,"zero GUID reached native lookup");
}
int realReadonlyLookup()
{
    for (const auto engine : {ProtocolEngineKind::Hysteria2,ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary,WindowsUserspaceSlot::Reserve}) {
            const auto& identity=windowsUserspaceSlotIdentity(engine,slot);
            const auto result=windowsLookupInterfaceGuid(identity.adapterGuid);
            std::cout<<identity.tunName<<" reliable="<<result.reliable<<" present="<<result.interfaceLuid.has_value()<<'\n';
            expect(result.reliable && !result.interfaceLuid,"owner PC fixed adapter absence was not positively observed");
        }
    }
    const auto zero=windowsLookupInterfaceGuid({});
    expect(!zero.reliable,"native lookup accepted zero GUID");
    std::cout<<"PASS read-only production interface lookup for four absent fixed adapters / zero GUID refused\n";
    return 0;
}
}
int main(int argc,char** argv) { try {
    if (argc==2 && std::string_view(argv[1])=="--real-readonly") return realReadonlyLookup();
    expect(argc==1,"unexpected argument");
    lookupTests();
    const auto r=request();
    WindowsWireGuardNetworkPlan plan{.interfaceAddresses=r.expectedInterfaceAddresses,.dnsServers=r.expectedDnsServers,
        .mtu=r.expectedMtu,.endpoint=r.candidateEndpoint.endpoint,.routes=r.expectedAllowedRoutes};
    auto dualStack = plan;
    const WireGuardIpAddress ipv6{.family=WireGuardAddressFamily::Ipv6,.bytes={0x20,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
    dualStack.interfaceAddresses.push_back({.address=ipv6,.prefixLength=64});
    dualStack.routes.push_back({.address={.family=WireGuardAddressFamily::Ipv6},.prefixLength=0});
    dualStack.dnsServers.push_back(ipv6);
    expect(windowsManagedAwgObservationPlan(dualStack,false)==dualStack,
        "an unproven/failed IPv6 observation silently dropped mandatory rows");
    expect(windowsManagedAwgObservationPlan(dualStack,true)==plan &&
        dualStack.interfaceAddresses.size()==plan.interfaceAddresses.size()+1U,
        "positive family absence damaged IPv4 obligations or changed the full WFP plan");
    auto inverse = plan;
    inverse.inverseMode = true;
    inverse.routes = {p4(8, 8, 8, 0, 24), p4(10, 8, 0, 1, 32)};
    const auto inverseObservation = windowsManagedAwgObservationPlan(inverse, false);
    expect(inverseObservation.routes == inverse.routes && inverseObservation.dnsServers.empty() &&
        inverse.dnsServers == plan.dnsServers,
        "inverse observation required original defaults or adapter-wide DNS, or mutated bound resolver authority");
    auto interleaved=dualStack;
    auto secondIpv6=ipv6;secondIpv6.bytes[15]=2U;
    const auto firstIpv4=v4(9,9,9,9);
    const auto secondIpv4=v4(1,1,1,1);
    interleaved.dnsServers={secondIpv6,firstIpv4,ipv6,secondIpv4,firstIpv4,secondIpv6};
    const auto originalInterleaved=interleaved;
    auto canonicalInterleaved=interleaved;
    canonicalInterleaved.dnsServers={secondIpv4,firstIpv4,ipv6,secondIpv6};
    expect(windowsManagedAwgObservationPlan(interleaved,false)==canonicalInterleaved &&
        interleaved==originalInterleaved,
        "native DNS projection did not canonicalize per-family sets or mutated the signed input");
    auto canonicalIpv4=plan;
    canonicalIpv4.dnsServers={secondIpv4,firstIpv4};
    expect(windowsManagedAwgObservationPlan(interleaved,true)==canonicalIpv4 &&
        interleaved==originalInterleaved,
        "IPv6 absence changed the IPv4 DNS set or mutated the signed plan");
    expect(windowsManagedAwgCanonicalDnsServers({firstIpv4,ipv6,secondIpv4,firstIpv4})==
        windowsManagedAwgCanonicalDnsServers({secondIpv4,firstIpv4,ipv6,ipv6}),
        "resolver order or duplicate Windows DNS rows changed resolver authority");
    expect(windowsManagedAwgCanonicalDnsServers({firstIpv4,ipv6})!=
        windowsManagedAwgCanonicalDnsServers({firstIpv4,secondIpv6}) &&
        windowsManagedAwgCanonicalDnsServers({firstIpv4,ipv6})!=
        windowsManagedAwgCanonicalDnsServers({firstIpv4}),
        "canonical DNS comparison admitted a missing or foreign resolver");
    expect(windowsManagedAwgAddressAllowed(plan,r.expectedInterfaceAddresses[0],false),"expected address denied");
    expect(!windowsManagedAwgAddressAllowed(plan,p4(10,9,0,1,32),false),"foreign manual address admitted");
    WireGuardIpPrefix link{.address={.family=WireGuardAddressFamily::Ipv6,.bytes={0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},.prefixLength=64};
    expect(windowsManagedAwgAddressAllowed(plan,link,true),"well known link local denied");
    expect(!windowsManagedAwgAddressAllowed(plan,link,false),"manual link local treated as automatic");
    const WireGuardIpAddress zero{.family=WireGuardAddressFamily::Ipv4};
    expect(windowsManagedAwgRouteAllowed(plan,p4(0,0,0,0,0),zero,0,true,false),"expected route denied");
    expect(!windowsManagedAwgRouteAllowed(plan,p4(8,8,8,8,32),zero,0,true,false),"foreign manual route admitted");
    expect(!windowsManagedAwgRouteAllowed(plan,p4(0,0,0,0,0),v4(10,8,0,1),0,true,false),"gateway route admitted");
    expect(!windowsManagedAwgRouteAllowed(plan,p4(0,0,0,0,0),zero,0,false,true),"arbitrary automatic default admitted");
    expect(windowsManagedAwgRouteAllowed(plan,p4(10,8,0,2,32),zero,256,false,true),"derived self route denied");
    expect(windowsManagedAwgRouteAllowed(plan,p4(224,0,0,0,4),zero,256,false,true),"OS multicast route denied");
    expect(windowsManagedAwgRoutePrefixKind(plan,p4(224,0,0,0,4))==WindowsManagedAwgRoutePrefixKind::Ipv4Multicast &&
        windowsManagedAwgRoutePrefixKind(plan,p4(255,255,255,255,32))==WindowsManagedAwgRoutePrefixKind::Ipv4LimitedBroadcast &&
        windowsManagedAwgRoutePrefixKind(plan,{.address={.family=WireGuardAddressFamily::Ipv6,.bytes={0xfe,0x80}},.prefixLength=64})==WindowsManagedAwgRoutePrefixKind::Ipv6LinkLocal &&
        windowsManagedAwgRoutePrefixKind(plan,p4(0,0,0,0,0))==WindowsManagedAwgRoutePrefixKind::Default &&
        windowsManagedAwgRoutePrefixKind(plan,p4(8,8,8,8,32))==WindowsManagedAwgRoutePrefixKind::Unknown,
        "safe route diagnostic classifier confused a known automatic prefix with default/foreign payload");
    expect(!windowsManagedAwgRouteAllowed(plan,p4(224,0,0,0,4),zero,0,true,false),"manual multicast not in plan admitted");
    // Real GetIpForwardTable2 rows use LOCAL(2), either Manual(0) or
    // WellKnown(1), metric 256 and zero next hop. Payload remains NETMGMT(3).
    const auto limitedBroadcast=p4(255,255,255,255,32);
    expect(windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,zero,256,2,0),
        "real Windows LOCAL/Manual limited-broadcast row denied");
    expect(!windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,zero,0,2,0) &&
        !windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,zero,255,2,0) &&
        !windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,zero,257,2,0),
        "LOCAL/Manual limited-broadcast exception admitted an unproved metric");
    expect(!windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,v4(10,8,0,1),256,2,0),
        "LOCAL/Manual limited-broadcast exception admitted a gateway");
    auto subnetPlan=plan;
    subnetPlan.interfaceAddresses={p4(10,8,0,2,24)};
    for (const auto origin : {0U,1U}) {
        for (const auto& prefix : {p4(10,8,0,2,32),p4(10,8,0,0,24),p4(10,8,0,255,32),
                p4(224,0,0,0,4),limitedBroadcast}) {
            expect(windowsManagedAwgNativeRouteAllowed(subnetPlan,prefix,zero,256,2,origin),
                "Windows LOCAL host/subnet/broadcast/multicast row was denied");
            expect(!windowsManagedAwgNativeRouteAllowed(subnetPlan,prefix,zero,0,2,origin) &&
                !windowsManagedAwgNativeRouteAllowed(subnetPlan,prefix,zero,257,2,origin) &&
                !windowsManagedAwgNativeRouteAllowed(subnetPlan,prefix,v4(10,8,0,1),256,2,origin),
                "LOCAL route accepted a foreign metric or next hop");
        }
        expect(!windowsManagedAwgNativeRouteAllowed(subnetPlan,p4(0,0,0,0,0),zero,256,2,origin) &&
            !windowsManagedAwgNativeRouteAllowed(subnetPlan,p4(8,8,8,8,32),zero,256,2,origin) &&
            !windowsManagedAwgNativeRouteAllowed(subnetPlan,p4(10,9,0,0,24),zero,256,2,origin),
            "LOCAL origin admitted default or foreign rows");
    }
    const WireGuardIpAddress zero6{.family=WireGuardAddressFamily::Ipv6};
    const WireGuardIpPrefix linkSubnet{.address={.family=WireGuardAddressFamily::Ipv6,.bytes={0xfe,0x80}},.prefixLength=64};
    auto observedLinkPlan=plan;
    observedLinkPlan.interfaceAddresses.push_back(link);
    auto linkHost=link;linkHost.prefixLength=128U;
    auto foreignLinkHost=linkHost;foreignLinkHost.address.bytes[15]=2U;
    for (const auto origin : {0U,1U}) {
        expect(windowsManagedAwgNativeRouteAllowed(observedLinkPlan,linkSubnet,zero6,256,2,origin) &&
            windowsManagedAwgNativeRouteAllowed(observedLinkPlan,linkHost,zero6,256,2,origin),
            "observed link-local host or fixed subnet was denied");
        expect(!windowsManagedAwgNativeRouteAllowed(plan,linkHost,zero6,256,2,origin) &&
            !windowsManagedAwgNativeRouteAllowed(observedLinkPlan,foreignLinkHost,zero6,256,2,origin),
            "unobserved link-local host route gained authority");
    }
    expect(!windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,zero,256,3,0) &&
        !windowsManagedAwgNativeRouteAllowed(plan,limitedBroadcast,zero,256,2,2),
        "limited-broadcast exception admitted a foreign protocol/origin");
    expect(windowsManagedAwgNativeRouteAllowed(plan,p4(224,0,0,0,4),zero,256,2,1) &&
        windowsManagedAwgNativeRouteAllowed(plan,p4(0,0,0,0,0),zero,0,3,0),
        "existing WellKnown local or expected NETMGMT payload route regressed");
    expect(!windowsManagedAwgNativeRouteAllowed(plan,p4(0,0,0,0,0),zero,0,3,1),
        "NETMGMT payload route admitted a foreign origin");
    const WindowsWfpGuardTunnel tunnel{.interfaceLuid=55,.endpoint=r.candidateEndpoint.endpoint,.agentManagedEndpoint=true};
    auto desired=makeWindowsWfpGuardDesiredState(std::span(&tunnel,1),{},true);
    expect(desired.has_value(),"managed desired state rejected");
    for(const auto& filter:desired->filters) expect(filter.role!=WindowsWfpGuardFilterRole::EndpointIpv4 &&
        filter.role!=WindowsWfpGuardFilterRole::EndpointIpv6,"broad endpoint-only permit leaked into managed guard");
    auto neutral=plan; neutral.interfaceAddresses.clear(); neutral.routes.clear(); neutral.dnsServers.clear();
    auto diagnostic=plan; diagnostic.role=WindowsWireGuardNetworkPlanRole::ProbeStandby;
    expect(windowsManagedAwgRouteAllowed(diagnostic,p4(0,0,0,0,0),zero,WindowsStandbyProbeRouteMetric,true,false) &&
        !windowsManagedAwgRouteAllowed(diagnostic,p4(0,0,0,0,0),zero,0,true,false) &&
        !windowsManagedAwgRouteAllowed(diagnostic,p4(8,8,8,8,32),zero,WindowsStandbyProbeRouteMetric,true,false),
        "diagnostic standby admitted active/default or foreign payload routes");
    expect(!windowsManagedAwgAddressAllowed(neutral,r.expectedInterfaceAddresses[0],false),"neutral helper admitted payload address");
    expect(!windowsManagedAwgRouteAllowed(neutral,p4(0,0,0,0,0),zero,0,true,false),"neutral helper admitted payload default route");
    expect(windowsManagedAwgAddressAllowed(neutral,link,true),"neutral helper denied automatic link-local address");
    auto standby=tunnel;standby.endpointOnly=true;
    const auto endpointOnly=makeWindowsWfpGuardDesiredState(std::span(&standby,1),{},true);
    expect(endpointOnly.has_value(),"managed endpoint-only guard rejected");
    for(const auto& filter:endpointOnly->filters) expect(filter.role!=WindowsWfpGuardFilterRole::EndpointIpv4 &&
        filter.role!=WindowsWfpGuardFilterRole::EndpointIpv6 && filter.role!=WindowsWfpGuardFilterRole::TunnelIpv4 &&
        filter.role!=WindowsWfpGuardFilterRole::TunnelIpv6,"neutral managed guard admitted broad endpoint or payload permit");
    std::cout<<"PASS managed AWG rejects foreign network rows / broad endpoint roles\n";return 0;
} catch(const std::exception& e) { std::cerr<<e.what()<<'\n';return 1; } }
