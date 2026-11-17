#include "agent/windows/WindowsApplicationDns.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

WireGuardIpAddress ipv4(const std::uint8_t last = 53U)
{
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv4};
    result.bytes[0] = 192U; result.bytes[1] = 0U; result.bytes[2] = 2U; result.bytes[3] = last;
    return result;
}

WireGuardIpAddress ipv6(const std::uint8_t last = 53U)
{
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv6};
    result.bytes[0] = 0x20U; result.bytes[1] = 0x01U; result.bytes[2] = 0x0dU; result.bytes[3] = 0xb8U;
    result.bytes.back() = last;
    return result;
}

SOCKADDR_INET nativeAddress(const WireGuardIpAddress& value)
{
    SOCKADDR_INET result{};
    result.si_family = value.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
    if (result.si_family == AF_INET) std::memcpy(&result.Ipv4.sin_addr, value.bytes.data(), 4U);
    else std::memcpy(&result.Ipv6.sin6_addr, value.bytes.data(), 16U);
    return result;
}

WindowsApplicationDnsAdapter adapter(const std::uint64_t luid = 7U)
{
    WindowsApplicationDnsAdapter result;
    auto& row = result.interfaceRow;
    row.InterfaceLuid.Value = luid;
    row.InterfaceIndex = static_cast<NET_IFINDEX>(luid);
    row.InterfaceGuid.Data1 = static_cast<ULONG>(luid);
    row.Type = IF_TYPE_ETHERNET_CSMACD;
    row.TunnelType = TUNNEL_TYPE_NONE;
    row.OperStatus = IfOperStatusUp;
    row.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    for (const auto source : {ipv4(10U), ipv6(10U)}) {
        MIB_UNICASTIPADDRESS_ROW assigned{};
        assigned.InterfaceLuid = row.InterfaceLuid;
        assigned.InterfaceIndex = row.InterfaceIndex;
        assigned.Address = nativeAddress(source);
        assigned.DadState = IpDadStatePreferred;
        assigned.ValidLifetime = 600U;
        result.addresses.push_back(assigned);
    }
    result.resolvers = {ipv4(), ipv6()};
    return result;
}

std::vector<std::array<std::uint8_t, 16U>> exclusions()
{
    std::array<std::uint8_t, 16U> guid{};
    guid[0] = 99U;
    return {guid};
}

class FakeNative final : public IWindowsApplicationDnsNativeApi {
public:
    std::optional<std::vector<WindowsApplicationDnsAdapter>> observations{{adapter()}};
    bool identityUnavailable{false};
    bool readbackUnavailable{false};
    bool readbackChanged{false};
    bool routeUnavailable{false};
    std::function<bool(const WireGuardIpAddress&)> rejectRoute;
    std::function<void(WindowsApplicationDnsRoute&)> changeRoute;
    std::size_t identityReads{0U};
    std::size_t routeReads{0U};

    std::optional<std::vector<WindowsApplicationDnsAdapter>> adapters() noexcept override { return observations; }
    std::optional<WindowsApplicationDnsRoute> route(const std::uint64_t luid, const WireGuardIpAddress& resolver) noexcept override
    {
        ++routeReads;
        if (rejectRoute && rejectRoute(resolver)) return std::nullopt;
        if (routeUnavailable) return std::nullopt;
        WindowsApplicationDnsRoute result;
        result.route.InterfaceLuid.Value = luid;
        result.route.InterfaceIndex = static_cast<NET_IFINDEX>(luid);
        result.route.ValidLifetime = 600U;
        result.route.DestinationPrefix.Prefix = nativeAddress(resolver.family == WireGuardAddressFamily::Ipv4
            ? direct_lan_detail::network(resolver, 24U).address : direct_lan_detail::network(resolver, 64U).address);
        result.route.DestinationPrefix.PrefixLength = resolver.family == WireGuardAddressFamily::Ipv4 ? 24U : 64U;
        result.route.NextHop.si_family = resolver.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        result.source = nativeAddress(resolver.family == WireGuardAddressFamily::Ipv4 ? ipv4(10U) : ipv6(10U));
        result.ipInterface.InterfaceLuid.Value = luid;
        result.ipInterface.InterfaceIndex = static_cast<NET_IFINDEX>(luid);
        result.ipInterface.Family = result.source.si_family;
        result.ipInterface.Connected = TRUE;
        if (changeRoute) changeRoute(result);
        return result;
    }
    std::optional<MIB_IF_ROW2> interfaceRow(const std::uint64_t luid) noexcept override
    {
        if (readbackUnavailable || !observations) return std::nullopt;
        for (const auto& observed : *observations) if (observed.interfaceRow.InterfaceLuid.Value == luid) {
            auto result = observed.interfaceRow;
            if (readbackChanged) ++result.InterfaceGuid.Data1;
            return result;
        }
        return std::nullopt;
    }
    std::optional<WindowsApplicationDnsPolicy> serviceIdentity() noexcept override
    {
        ++identityReads;
        if (identityUnavailable) return std::nullopt;
        // Opaque discovery results: no host account or application lookup runs.
        return WindowsApplicationDnsPolicy{.serviceHostApplicationId = {1U, 2U, 3U, 0U},
            .dnsCacheUserSecurityDescriptor = {1U, 0U, 4U, 0U}};
    }
};

const WindowsWfpGuardCondition* condition(const WindowsWfpGuardFilter& filter, const WindowsWfpGuardConditionKind kind)
{
    const auto found = std::ranges::find_if(filter.conditions, [kind](const auto& value) { return value.kind == kind; });
    return found == filter.conditions.end() ? nullptr : &*found;
}

void exactResolversAndBothDnsTransports()
{
    FakeNative native;
    const auto policy = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(policy && policy->bindings.size() == 2U, "IPv4 and IPv6 configured physical resolvers discovered without a VPN endpoint");
    const auto filters = makeWindowsApplicationDnsPermits(*policy);
    expect(filters && filters->size() == 8U, "each resolver has TCP/UDP outbound and response permits");
    for (std::size_t index = 0U; index < filters->size(); ++index) {
        const auto& filter = (*filters)[index];
        const auto* app = condition(filter, WindowsWfpGuardConditionKind::ApplicationId);
        const auto* user = condition(filter, WindowsWfpGuardConditionKind::UserIdentity);
        const auto* local = condition(filter, WindowsWfpGuardConditionKind::LocalInterface);
        const auto* remote = condition(filter, WindowsWfpGuardConditionKind::RemoteAddress);
        const auto* protocol = condition(filter, WindowsWfpGuardConditionKind::IpProtocol);
        const auto* port = condition(filter, WindowsWfpGuardConditionKind::RemotePort);
        expect(filter.action == WindowsWfpGuardAction::Permit && !filter.persistent &&
            filter.weight == 10U && filter.scopeLuid == 7U, "only high enough supplemental dynamic permits");
        expect(app && app->applicationId == policy->serviceHostApplicationId, "exact system svchost application identity retained");
        expect(user && user->userSecurityDescriptor == policy->dnsCacheUserSecurityDescriptor, "exact Dnscache service identity retained");
        expect(local && local->integerValue == 7U, "local interface restricted to physical adapter");
        expect(remote && remote->addressPrefix && remote->addressPrefix->address == policy->bindings[index / 4U].resolver &&
            remote->addressPrefix->prefixLength == (filter.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U), "only exact configured resolver hosts");
        expect(protocol && protocol->integerValue == (index % 4U < 2U ? 6U : 17U) && port && port->integerValue == 53U,
            "no arbitrary UDP or non-DNS port authority");
        if (index % 2U == 0U) {
            const auto* next = condition(filter, WindowsWfpGuardConditionKind::NextHopInterface);
            expect(next && next->integerValue == 7U && filter.conditions.size() == 7U, "outbound next hop must be physical");
            expect(!condition(filter, WindowsWfpGuardConditionKind::ArrivalInterface), "no outbound response exemption");
        } else {
            const auto* arrival = condition(filter, WindowsWfpGuardConditionKind::ArrivalInterface);
            const auto* flags = condition(filter, WindowsWfpGuardConditionKind::Flags);
            expect(condition(filter, WindowsWfpGuardConditionKind::NextHopInterfaceEmpty) && arrival &&
                arrival->integerValue == 7U && flags && flags->integerValue == FWP_CONDITION_FLAG_IS_REAUTHORIZE &&
                filter.conditions.size() == 9U, "responses require physical arrival, empty next hop and reauthorization");
        }
    }
}

void excludesOwnedAndOtherTunnelAdapters()
{
    FakeNative native;
    auto own = adapter(99U);
    auto tunnel = adapter(11U);
    tunnel.interfaceRow.Type = IF_TYPE_TUNNEL;
    tunnel.interfaceRow.TunnelType = TUNNEL_TYPE_OTHER;
    tunnel.interfaceRow.InterfaceAndOperStatusFlags.HardwareInterface = FALSE;
    native.observations->push_back(own);
    native.observations->push_back(tunnel);
    const auto policy = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(policy && policy->bindings.size() == 2U && native.routeReads == 2U, "owned and foreign tunnels cannot authorize a DNS permit");
    expect(!readWindowsApplicationDnsPolicy(native, {}), "owned GUID exclusions are mandatory");
    native.observations = std::vector<WindowsApplicationDnsAdapter>{tunnel};
    const auto tunnelOnly = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(tunnelOnly && tunnelOnly->bindings.empty() && makeWindowsApplicationDnsPermits(*tunnelOnly)->empty(),
        "a TUN-only network has no direct DNS authority");
}

void sourceAndRouteProofAreRequired()
{
    const std::vector<std::function<void(WindowsApplicationDnsRoute&)>> mutations{
        [](auto& value) { value.route.InterfaceLuid.Value = 42U; },
        [](auto& value) { value.route.InterfaceIndex = 42U; },
        [](auto& value) { value.route.Loopback = TRUE; },
        [](auto& value) { value.route.ValidLifetime = 0U; },
        [](auto& value) { value.route.DestinationPrefix.Prefix = nativeAddress(ipv4(90U)); },
        [](auto& value) { value.source = nativeAddress(ipv4(90U)); },
        [](auto& value) { value.ipInterface.InterfaceLuid.Value = 42U; },
        [](auto& value) { value.ipInterface.InterfaceIndex = 42U; },
        [](auto& value) { value.ipInterface.Connected = FALSE; },
    };
    for (const auto& mutation : mutations) {
        FakeNative native;
        native.changeRoute = mutation;
        expect(!readWindowsApplicationDnsPolicy(native, exclusions()), "unproved route or assigned source cannot authorize direct DNS");
        expect(native.identityReads == 0U, "identity is not sufficient without physical-route proof");
    }
    FakeNative unavailable;
    unavailable.routeUnavailable = true;
    expect(!readWindowsApplicationDnsPolicy(unavailable, exclusions()), "route discovery failure closes DNS authority");
    for (const bool invalidLifetime : {false, true}) {
        FakeNative native;
        for (auto& assigned : native.observations->front().addresses)
            if (invalidLifetime) assigned.ValidLifetime = 0U;
            else assigned.DadState = IpDadStateTentative;
        expect(!readWindowsApplicationDnsPolicy(native, exclusions()), "only current preferred assigned sources count");
    }
}

void interfaceReadbackAndServiceIdentityFailClosed()
{
    for (unsigned failure = 0U; failure < 3U; ++failure) {
        FakeNative native;
        native.readbackUnavailable = failure == 0U;
        native.readbackChanged = failure == 1U;
        native.identityUnavailable = failure == 2U;
        expect(!readWindowsApplicationDnsPolicy(native, exclusions()), "readback race or missing service identity cannot widen DNS access");
    }
}

void nativeRouteDiagnosticsOnlyDescribeFailedDiscovery()
{
    WindowsManagedAwgDiagnosticScope scope;
    FakeNative native;
    native.rejectRoute = [](const auto&) {
        windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6411), ERROR_NETWORK_UNREACHABLE);
        return true;
    };
    expect(!readWindowsApplicationDnsPolicy(native, exclusions()), "no proved DNS route still fails closed");
    auto detail = windowsManagedAwgDiagnosticDetail();
    expect(static_cast<std::uint32_t>(detail.step) == 6411U && detail.status == ERROR_NETWORK_UNREACHABLE,
        "final DNS discovery failure preserves the real route status");

    windowsManagedAwgDiagnosticReset();
    native.rejectRoute = [](const auto& resolver) {
        if (resolver.family != WireGuardAddressFamily::Ipv4) return false;
        windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6411), ERROR_NETWORK_UNREACHABLE);
        return true;
    };
    const auto policy = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(policy && policy->bindings.size() == 1U &&
        windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "an unusable resolver candidate cannot poison successful alternative discovery");

    native.observations->front().resolvers.clear();
    expect(readWindowsApplicationDnsPolicy(native, exclusions()).has_value() &&
        windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "absence of configured physical resolvers is not a native error");
}

void configurationRefreshHasOnlyFreshBindings()
{
    FakeNative native;
    native.observations->front().resolvers.push_back(ipv4());
    auto before = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(before && before->bindings.size() == 2U, "duplicate configured resolvers do not multiply permits");
    native.observations = std::vector<WindowsApplicationDnsAdapter>{adapter(8U)};
    native.observations->front().resolvers = {ipv4(54U)};
    const auto after = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(after && after->bindings == std::vector<WindowsApplicationDnsBinding>{{.underlayLuid = 8U, .resolver = ipv4(54U)}},
        "fresh discovery contains only replacement adapter and replacement resolver");
    const auto filters = makeWindowsApplicationDnsPermits(*after);
    expect(filters && filters->size() == 4U && std::ranges::all_of(*filters, [](const auto& value) { return value.scopeLuid == 8U; }),
        "replacement policy has no stale interface permit");
}

void malformedPolicyCannotCreateBroadPermits()
{
    FakeNative native;
    const auto valid = readWindowsApplicationDnsPolicy(native, exclusions());
    expect(valid.has_value(), "fixture");
    for (unsigned mutation = 0U; mutation < 5U; ++mutation) {
        auto policy = *valid;
        if (mutation == 0U) policy.serviceHostApplicationId.clear();
        if (mutation == 1U) policy.dnsCacheUserSecurityDescriptor.clear();
        if (mutation == 2U) policy.bindings.front().underlayLuid = 0U;
        if (mutation == 3U) policy.bindings.front().resolver.bytes.fill(0U);
        if (mutation == 4U) policy.bindings.resize(MaximumWindowsApplicationDnsBindings + 1U);
        expect(!makeWindowsApplicationDnsPermits(policy), "malformed policy cannot create an arbitrary DNS permit");
    }
    expect(makeWindowsApplicationDnsPermits(WindowsApplicationDnsPolicy{})->empty(), "no configured physical DNS grants no authority");
}

void unrelatedTrafficDoesNotMatchPermits()
{
    FakeNative native;
    const auto policy = readWindowsApplicationDnsPolicy(native, exclusions());
    const auto filters = makeWindowsApplicationDnsPermits(*policy);
    struct Connection {
        std::vector<std::uint8_t> application;
        std::vector<std::uint8_t> service;
        std::uint64_t local{7U};
        std::uint64_t nextHop{7U};
        WireGuardIpAddress remote{ipv4()};
        std::uint16_t port{53U};
        std::uint8_t protocol{17U};
    };
    const auto matches = [&](const Connection& connection) {
        return std::ranges::any_of(*filters, [&](const auto& filter) {
            return std::ranges::all_of(filter.conditions, [&](const auto& term) {
                switch (term.kind) {
                case WindowsWfpGuardConditionKind::ApplicationId: return term.applicationId == connection.application;
                case WindowsWfpGuardConditionKind::UserIdentity: return term.userSecurityDescriptor == connection.service;
                case WindowsWfpGuardConditionKind::LocalInterface: return term.integerValue == connection.local;
                case WindowsWfpGuardConditionKind::NextHopInterface: return term.integerValue == connection.nextHop;
                case WindowsWfpGuardConditionKind::RemoteAddress:
                    return term.addressPrefix && term.addressPrefix->address == connection.remote;
                case WindowsWfpGuardConditionKind::RemotePort: return term.integerValue == connection.port;
                case WindowsWfpGuardConditionKind::IpProtocol: return term.integerValue == connection.protocol;
                default: return false; // An ordinary outbound is never a response reauthorization.
                }
            });
        });
    };
    const Connection admitted{.application = policy->serviceHostApplicationId, .service = policy->dnsCacheUserSecurityDescriptor};
    expect(matches(admitted), "exact Dnscache resolver connection admitted");
    for (unsigned mutation = 0U; mutation < 7U; ++mutation) {
        auto connection = admitted;
        if (mutation == 0U) connection.application = {9U};
        if (mutation == 1U) connection.service = {9U};
        if (mutation == 2U) connection.local = 99U;
        if (mutation == 3U) connection.nextHop = 99U;
        if (mutation == 4U) connection.remote = ipv4(99U);
        if (mutation == 5U) connection.port = 443U;
        if (mutation == 6U) connection.protocol = 1U;
        expect(!matches(connection), "another app, service, adapter, resolver, port or transport has no DNS exemption");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"exact resolver identities and TCP UDP response pairs", exactResolversAndBothDnsTransports},
        {"owned and foreign tunnels excluded", excludesOwnedAndOtherTunnelAdapters},
        {"physical route and source proof required", sourceAndRouteProofAreRequired},
        {"interface readback and service identity fail closed", interfaceReadbackAndServiceIdentityFailClosed},
        {"native diagnostics follow final DNS discovery result", nativeRouteDiagnosticsOnlyDescribeFailedDiscovery},
        {"refresh discards stale adapter and resolver bindings", configurationRefreshHasOnlyFreshBindings},
        {"malformed policy never grants broad DNS", malformedPolicyCannotCreateBroadPermits},
        {"unrelated apps services peers ports and adapters denied", unrelatedTrafficDoesNotMatchPermits},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
