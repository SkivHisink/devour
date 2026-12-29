#include "agent/windows/WindowsManagedAwgNetworkObserver.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#ifdef _WIN32
#include "agent/AgentManagedAwgContract.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsInterfaceLookup.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "profile/OpenSslCrypto.h"
#include "diagnostics/DiagnosticLog.h"
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <sstream>

namespace devour::agent {
static_assert(MaximumAgentManagedAwgPayloadRoutes == MaximumWindowsInverseRoutes);
namespace {
bool sameAddress(const SOCKADDR_INET& actual, const WireGuardIpAddress& expected) noexcept
{
    if (expected.family == WireGuardAddressFamily::Ipv4)
        return actual.si_family == AF_INET && std::memcmp(&actual.Ipv4.sin_addr, expected.bytes.data(), 4U) == 0;
    return actual.si_family == AF_INET6 && std::memcmp(&actual.Ipv6.sin6_addr, expected.bytes.data(), 16U) == 0;
}
std::string addressIdentity(const SOCKADDR_INET& actual)
{
    std::string result = actual.si_family == AF_INET ? "4:" : "6:";
    const auto* bytes = actual.si_family == AF_INET
        ? reinterpret_cast<const std::uint8_t*>(&actual.Ipv4.sin_addr)
        : reinterpret_cast<const std::uint8_t*>(&actual.Ipv6.sin6_addr);
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t i = 0; i < (actual.si_family == AF_INET ? 4U : 16U); ++i) {
        result += hex[bytes[i] >> 4U]; result += hex[bytes[i] & 15U];
    }
    return result;
}
template<class T> struct MibFree { void operator()(T* table) const noexcept { if (table) FreeMibTable(table); } };
WireGuardIpAddress projectAddress(const SOCKADDR_INET& value)
{
    WireGuardIpAddress result;
    result.family = value.si_family == AF_INET ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6;
    const auto* source = value.si_family == AF_INET ? static_cast<const void*>(&value.Ipv4.sin_addr) : static_cast<const void*>(&value.Ipv6.sin6_addr);
    std::memcpy(result.bytes.data(), source, value.si_family == AF_INET ? 4U : 16U);
    return result;
}
WireGuardIpPrefix masked(WireGuardIpPrefix value, bool broadcast = false)
{
    const auto bits = value.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    for (unsigned bit = value.prefixLength; bit < bits; ++bit) {
        const auto mask = static_cast<std::uint8_t>(1U << (7U-bit%8U));
        if (broadcast) value.address.bytes[bit/8U] |= mask;
        else value.address.bytes[bit/8U] &= static_cast<std::uint8_t>(~mask);
    }
    return value;
}
}
std::vector<WireGuardIpAddress> windowsManagedAwgCanonicalDnsServers(
    std::vector<WireGuardIpAddress> values)
{
    std::sort(values.begin(), values.end(), [](const auto& left, const auto& right) {
        if (left.family != right.family) return left.family < right.family;
        return left.bytes < right.bytes;
    });
    values.erase(std::unique(values.begin(), values.end()), values.end());
    return values;
}
WindowsWireGuardNetworkPlan windowsManagedAwgObservationPlan(
    const WindowsWireGuardNetworkPlan& expected, const bool ipv6FamilyProvenAbsent)
{
    auto result = expected;
    // Inverse and diagnostic payloads use explicit bound DNS queries. Their
    // configured resolvers are authority for those queries, not OS DNS rows.
    if (result.inverseMode || result.role == WindowsWireGuardNetworkPlanRole::ProbeStandby)
        result.dnsServers.clear();
    result.dnsServers = windowsManagedAwgCanonicalDnsServers(std::move(result.dnsServers));
    if (!ipv6FamilyProvenAbsent) return result;
    if (result.routingBaseRouteCount) {
        result.routingBaseRouteCount = static_cast<std::uint8_t>(std::ranges::count_if(result.baseRoutes(),
            [](const auto& prefix) { return prefix.address.family == WireGuardAddressFamily::Ipv4; }));
    }
    std::erase_if(result.interfaceAddresses, [](const auto& prefix) {
        return prefix.address.family == WireGuardAddressFamily::Ipv6;
    });
    std::erase_if(result.routes, [](const auto& prefix) {
        return prefix.address.family == WireGuardAddressFamily::Ipv6;
    });
    std::erase_if(result.dnsServers, [](const auto& address) {
        return address.family == WireGuardAddressFamily::Ipv6;
    });
    return result;
}
bool windowsManagedAwgAddressAllowed(const WindowsWireGuardNetworkPlan& plan,
    const WireGuardIpPrefix& address, const bool automaticLinkLocal) noexcept
{
    if (std::find(plan.interfaceAddresses.begin(), plan.interfaceAddresses.end(), address) != plan.interfaceAddresses.end()) return true;
    return automaticLinkLocal && windowsAutomaticLinkLocalAddress(address, IpPrefixOriginWellKnown);
}
bool windowsAutomaticLinkLocalAddress(const WireGuardIpPrefix& address, const std::uint32_t prefixOrigin) noexcept
{
    if (prefixOrigin != IpPrefixOriginWellKnown) return false;
    const auto& bytes = address.address.bytes;
    if (address.address.family == WireGuardAddressFamily::Ipv4) {
        return address.prefixLength == 16U && bytes[0] == 169U && bytes[1] == 254U &&
            bytes[2] != 0U && bytes[2] != 255U;
    }
    return (address.prefixLength == 64U || address.prefixLength == 128U) &&
        bytes[0] == 0xfeU && (bytes[1] & 0xc0U) == 0x80U;
}
WindowsManagedAwgRoutePrefixKind windowsManagedAwgRoutePrefixKind(
    const WindowsWireGuardNetworkPlan& plan, const WireGuardIpPrefix& prefix) noexcept
{
    using Kind = WindowsManagedAwgRoutePrefixKind;
    if (prefix.prefixLength == 0U) return Kind::Default;
    // Windows well-known multicast, link-local and limited-broadcast rows.
    if (prefix.address.family == WireGuardAddressFamily::Ipv4 && prefix == WireGuardIpPrefix{.address={.family=WireGuardAddressFamily::Ipv4,.bytes={224,0,0,0}},.prefixLength=4}) return Kind::Ipv4Multicast;
    if (prefix.address.family == WireGuardAddressFamily::Ipv4 && prefix == WireGuardIpPrefix{.address={.family=WireGuardAddressFamily::Ipv4,.bytes={255,255,255,255}},.prefixLength=32}) return Kind::Ipv4LimitedBroadcast;
    if (prefix.address.family == WireGuardAddressFamily::Ipv6 && prefix == WireGuardIpPrefix{.address={.family=WireGuardAddressFamily::Ipv6,.bytes={0xff}},.prefixLength=8}) return Kind::Ipv6Multicast;
    if (prefix == WireGuardIpPrefix{.address={.family=WireGuardAddressFamily::Ipv6,.bytes={0xfe,0x80}},.prefixLength=64}) return Kind::Ipv6LinkLocal;
    for (const auto& address : plan.interfaceAddresses) {
        if (prefix.address.family != address.address.family) continue;
        auto host=address; host.prefixLength=address.address.family==WireGuardAddressFamily::Ipv4?32U:128U;
        if (prefix==host) return Kind::ExpectedInterfaceHost;
        if (prefix==masked(address)) return Kind::ExpectedInterfaceSubnet;
        if (address.address.family==WireGuardAddressFamily::Ipv4) { auto broad=masked(address,true); broad.prefixLength=32U; if(prefix==broad) return Kind::ExpectedInterfaceBroadcast; }
    }
    return Kind::Unknown;
}
bool windowsManagedAwgRouteAllowed(const WindowsWireGuardNetworkPlan& plan, const WireGuardIpPrefix& prefix,
    const WireGuardIpAddress& nextHop, const std::uint32_t metric, const bool manual, const bool localAutomatic) noexcept
{
    if (nextHop.family != prefix.address.family || std::any_of(nextHop.bytes.begin(), nextHop.bytes.end(), [](auto b) { return b != 0U; })) return false;
    if (manual) return metric == (plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
        ? WindowsStandbyProbeRouteMetric : 0U) && std::find(plan.routes.begin(), plan.routes.end(), prefix) != plan.routes.end();
    if (!localAutomatic || metric != 256U) return false;
    const auto kind = windowsManagedAwgRoutePrefixKind(plan, prefix);
    return kind != WindowsManagedAwgRoutePrefixKind::Unknown && kind != WindowsManagedAwgRoutePrefixKind::Default;
}
bool windowsManagedAwgNativeRouteAllowed(const WindowsWireGuardNetworkPlan& plan,
    const WireGuardIpPrefix& prefix, const WireGuardIpAddress& nextHop, const std::uint32_t metric,
    const std::uint32_t protocol, const std::uint32_t origin) noexcept
{
    if (protocol == MIB_IPPROTO_NETMGMT) {
        return origin == NlroManual && windowsManagedAwgRouteAllowed(plan, prefix, nextHop, metric, true, false);
    }
    if (protocol != MIB_IPPROTO_LOCAL) return false;
    // Windows uses either origin for its derived host/subnet/broadcast and
    // well-known multicast/link-local rows. The prefix, metric and zero next
    // hop checks still apply; a manual origin alone never grants authority.
    return (origin == NlroManual || origin == NlroWellKnown) &&
        windowsManagedAwgRouteAllowed(plan, prefix, nextHop, metric, false, true);
}
bool WindowsSystemManagedAwgNetworkObserver::helperProcessExited(const std::uint32_t pid,
    const std::uint64_t creationTime) noexcept
{
    if (!pid || !creationTime) return false;
    const HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return GetLastError() == ERROR_INVALID_PARAMETER;
    FILETIME created{}, exited{}, kernel{}, user{};
    bool gone = false;
    if (GetProcessTimes(process, &created, &exited, &kernel, &user)) {
        ULARGE_INTEGER native{}; native.LowPart = created.dwLowDateTime; native.HighPart = created.dwHighDateTime;
        gone = native.QuadPart != creationTime || WaitForSingleObject(process, 0U) == WAIT_OBJECT_0;
    }
    CloseHandle(process); return gone;
}
std::optional<bool> WindowsSystemManagedAwgNetworkObserver::adapterExists(
    const std::array<std::uint8_t, 16U>& guid) noexcept
{
    const auto lookup = windowsLookupInterfaceGuid(guid);
    if (!lookup.reliable) return std::nullopt;
    return lookup.interfaceLuid.has_value();
}
WindowsManagedAwgNetworkProof WindowsSystemManagedAwgNetworkObserver::observe(
    const std::array<std::uint8_t, 16U>& guid, const std::uint64_t luid,
    const WindowsWireGuardNetworkPlan& expected) noexcept
{
    const auto failed = [](const std::uint64_t stage, const std::uint32_t nativeError = 0U,
                           const std::uint64_t detail = 0U) {
        (void)windowsManagedAwgDiagnosticFailure(
            static_cast<WindowsManagedAwgDiagnosticStep>(3500U + stage), nativeError);
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::AmneziaWireGuard) + 1U},
            {diagnostics::Field::Operation, 119U},
            {diagnostics::Field::ProbeStage, stage},
            {diagnostics::Field::SystemError, nativeError},
            {diagnostics::Field::Error, detail},
        });
        return WindowsManagedAwgNetworkProof{};
    };
    try {
        const bool probeStandby = expected.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
        if (!luid || expected.lanOnly || expected.endpointOnly ||
            expected.interfaceAddresses.size() > MaximumWireGuardInterfaceAddresses ||
            !windowsWireGuardRoutingRuleRoutesValid(expected) ||
            expected.routes.size() > windowsWireGuardPayloadRouteLimit(
                expected.inverseMode, false, expected.routingBaseRouteCount) ||
            expected.mtu == 0U) return failed(1U);
        GUID native{}; std::memcpy(&native, guid.data(), sizeof(native));
        NET_LUID observed{};
        const auto luidError = ConvertInterfaceGuidToLuid(&native, &observed);
        if (luidError != NO_ERROR || observed.Value != luid) return failed(2U, luidError, observed.Value != luid ? 1U : 0U);
        MIB_IF_ROW2 interfaceRow{}; interfaceRow.InterfaceLuid.Value = luid;
        const auto interfaceError = readWindowsInterfaceRow(&interfaceRow);
        if (interfaceError != NO_ERROR || std::memcmp(&interfaceRow.InterfaceGuid, &native, sizeof(native)) != 0) return failed(3U, interfaceError);
        const std::wstring_view observedAlias(interfaceRow.Alias);
        if (!isFixedWindowsAmneziaWireGuardServiceName(observedAlias)) return failed(4U);
        const bool ipv6Absent = windowsIpv6FamilyAbsent(luid, guid);
        const auto observationPlan = windowsManagedAwgObservationPlan(expected, ipv6Absent);
        MIB_UNICASTIPADDRESS_TABLE* addressesRaw = nullptr;
        MIB_IPFORWARD_TABLE2* routesRaw = nullptr;
        const auto addressesError = GetUnicastIpAddressTable(AF_UNSPEC, &addressesRaw);
        if (addressesError != NO_ERROR) return failed(5U, addressesError);
        std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, MibFree<MIB_UNICASTIPADDRESS_TABLE>> addresses(addressesRaw);
        const auto routesError = GetIpForwardTable2(AF_UNSPEC, &routesRaw);
        if (routesError != NO_ERROR) return failed(6U, routesError);
        std::unique_ptr<MIB_IPFORWARD_TABLE2, MibFree<MIB_IPFORWARD_TABLE2>> routes(routesRaw);
        if (!addresses || !routes || addresses->NumEntries > 65536U ||
            routes->NumEntries > MaximumWindowsRouteTableEntries) return failed(7U);
        for (const auto& address : observationPlan.interfaceAddresses) {
            bool found = false;
            for (ULONG i = 0; i < addresses->NumEntries; ++i) {
                const auto& row = addresses->Table[i];
                if (row.InterfaceLuid.Value == luid && sameAddress(row.Address, address.address) &&
                    row.OnLinkPrefixLength == address.prefixLength && row.DadState == IpDadStatePreferred &&
                    row.SkipAsSource == (probeStandby ? TRUE : FALSE)) found = true;
            }
            if (!found) return failed(8U, 0U, static_cast<unsigned>(address.address.family));
        }
        for (const auto& prefix : observationPlan.routes) {
            bool found = false;
            const WireGuardIpAddress zero{.family = prefix.address.family};
            for (ULONG i = 0; i < routes->NumEntries; ++i) {
                const auto& row = routes->Table[i];
                if (row.InterfaceLuid.Value == luid && sameAddress(row.DestinationPrefix.Prefix, prefix.address) &&
                    row.DestinationPrefix.PrefixLength == prefix.prefixLength && sameAddress(row.NextHop, zero) &&
                    row.Protocol == MIB_IPPROTO_NETMGMT &&
                    row.Metric == (probeStandby ? WindowsStandbyProbeRouteMetric : 0U)) found = true;
            }
            if (!found) return failed(9U, 0U, static_cast<unsigned>(prefix.address.family));
        }
        WindowsSystemIpHelperNativeApi dnsApi;
        auto dns = dnsApi.readDns(luid);
        if (!dns) return failed(10U);
        if (ipv6Absent) {
            const auto disabled = [](const auto& address) {
                return address.family == WireGuardAddressFamily::Ipv6;
            };
            std::erase_if(dns->dnsServers, disabled);
            std::erase_if(dns->profileDnsServers, disabled);
        }
        // Diagnostic standby DNS servers are supplied only to its explicit
        // interface-bound query. They must never reach the system resolver.
        if (probeStandby) {
            if (!dns->dnsServers.empty() || !dns->profileDnsServers.empty()) return failed(11U);
        }
        const auto effectiveDns = windowsManagedAwgCanonicalDnsServers(dns->dnsServers);
        const auto profileDns = windowsManagedAwgCanonicalDnsServers(dns->profileDnsServers);
        const auto& adapterDns = observationPlan.dnsServers;
        const auto mismatch = (!std::ranges::equal(effectiveDns, adapterDns) ? 1U : 0U) |
            (!std::ranges::equal(profileDns, adapterDns) ? 2U : 0U);
        if (!probeStandby && mismatch) {
            return failed(11U, 0U, mismatch);
        }
        std::vector<std::string> facts;
        std::uint32_t interfaceMetric = 0U;
        facts.push_back("luid:" + std::to_string(luid));
        facts.push_back("index:" + std::to_string(interfaceRow.InterfaceIndex));
        if (ipv6Absent) facts.push_back("ipv6-family:absent");
        std::string guidFact = "guid:";
        for (const auto byte : guid) guidFact += std::to_string(byte) + ",";
        facts.push_back(std::move(guidFact));
        for (const auto family : {AF_INET, AF_INET6}) {
            if (family == AF_INET6 && ipv6Absent) continue;
            const bool configured = observationPlan.interfaceAddresses.empty() || std::any_of(observationPlan.interfaceAddresses.begin(), observationPlan.interfaceAddresses.end(),
                [family](const auto& p) { return (p.address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6) == family; });
            if (!configured) continue;
            MIB_IPINTERFACE_ROW ip{}; InitializeIpInterfaceEntry(&ip); ip.Family = static_cast<ADDRESS_FAMILY>(family); ip.InterfaceLuid.Value = luid;
            const auto mtuError = GetIpInterfaceEntry(&ip);
            if (mtuError != NO_ERROR || ip.NlMtu != expected.mtu)
                return failed(12U, mtuError, (ip.NlMtu != expected.mtu ? 1U : 0U) |
                    (family == AF_INET6 ? 2U : 0U));
            if (family == AF_INET || !interfaceMetric) interfaceMetric = ip.Metric;
            facts.push_back("mtu:" + std::to_string(family) + ":" + std::to_string(ip.NlMtu));
        }
        auto routePlan = observationPlan;
        std::size_t addressRows = 0U;
        for (ULONG i = 0; i < addresses->NumEntries; ++i) {
            const auto& row = addresses->Table[i]; if (row.InterfaceLuid.Value != luid) continue;
            if (++addressRows > 256U) return failed(15U);
            if (ipv6Absent && row.Address.si_family == AF_INET6) return failed(13U);
            std::uint64_t addressMismatch = 0U;
            if (row.Address.si_family != AF_INET && row.Address.si_family != AF_INET6) addressMismatch |= 1U;
            else if (!windowsManagedAwgAddressAllowed(observationPlan,
                    {.address=projectAddress(row.Address),.prefixLength=row.OnLinkPrefixLength},
                    row.PrefixOrigin==IpPrefixOriginWellKnown)) addressMismatch |= 2U;
            const WireGuardIpPrefix address{.address=projectAddress(row.Address),.prefixLength=row.OnLinkPrefixLength};
            const bool owned = std::find(observationPlan.interfaceAddresses.begin(),
                observationPlan.interfaceAddresses.end(), address) != observationPlan.interfaceAddresses.end();
            if (owned && row.DadState != IpDadStatePreferred) addressMismatch |= 4U;
            if (owned && row.SkipAsSource != (probeStandby ? TRUE : FALSE)) addressMismatch |= 8U;
            if (addressMismatch != 0U) return failed(14U, 0U, addressMismatch);
            if (owned) facts.push_back("address:" + addressIdentity(row.Address) + ":" + std::to_string(row.OnLinkPrefixLength));
            else routePlan.interfaceAddresses.push_back(address);
        }
        std::size_t routeRows = 0U;
        for (ULONG i = 0; i < routes->NumEntries; ++i) {
            const auto& row = routes->Table[i]; if (row.InterfaceLuid.Value != luid) continue;
            // Include allows up to 1024 manual payload rows plus bounded
            // Windows-derived host, subnet, broadcast and multicast rows.
            if (++routeRows > MaximumAgentManagedAwgPayloadRoutes + 1024U) return failed(18U);
            if (ipv6Absent && row.DestinationPrefix.Prefix.si_family == AF_INET6) return failed(16U);
            if ((row.DestinationPrefix.Prefix.si_family != AF_INET && row.DestinationPrefix.Prefix.si_family != AF_INET6) ||
                !windowsManagedAwgNativeRouteAllowed(routePlan, {.address=projectAddress(row.DestinationPrefix.Prefix),.prefixLength=row.DestinationPrefix.PrefixLength},
                    projectAddress(row.NextHop),row.Metric,static_cast<std::uint32_t>(row.Protocol),
                    static_cast<std::uint32_t>(row.Origin))) {
                const auto prefix = WireGuardIpPrefix{.address=projectAddress(row.DestinationPrefix.Prefix),
                    .prefixLength=row.DestinationPrefix.PrefixLength};
                const auto nextHop = projectAddress(row.NextHop);
                const bool zeroNextHop = nextHop.family == prefix.address.family &&
                    std::all_of(nextHop.bytes.begin(), nextHop.bytes.end(), [](const auto byte) { return byte == 0U; });
                // Fixed categories only: no actual metric, prefix length,
                // address, interface identity or configuration quantity.
                return failed(17U, 0U,
                    static_cast<std::uint64_t>(windowsManagedAwgRoutePrefixKind(routePlan, prefix)) |
                    (zeroNextHop ? 0x100U : 0U));
            }
            if (row.Protocol == MIB_IPPROTO_NETMGMT) {
                facts.push_back("route:" + addressIdentity(row.DestinationPrefix.Prefix) + ":" +
                    std::to_string(row.DestinationPrefix.PrefixLength) + ":" + addressIdentity(row.NextHop) + ":" +
                    std::to_string(row.Metric) + ":" + std::to_string(row.Protocol));
            }
        }
        for (const auto& server : adapterDns) {
            std::string identity = "dns:" + std::to_string(static_cast<unsigned>(server.family)) + ":";
            for (const auto byte : server.bytes) identity += std::to_string(byte) + ",";
            facts.push_back(std::move(identity));
        }
        std::sort(facts.begin(), facts.end());
        std::string state = "devour.managed-awg.network.v1\n";
        for (const auto& fact : facts) state += fact + "\n";
        if (state.size() > MaximumAgentManagedAwgNetworkStateDocumentBytes) return failed(19U);
        const auto hash = profile::sha256(state);
        if (!hash) return failed(20U);
        constexpr char hex[] = "0123456789abcdef"; std::string digest;
        for (const auto byte : *hash) { digest += hex[byte >> 4U]; digest += hex[byte & 15U]; }
        NET_LUID after{};
        const auto afterError = ConvertInterfaceGuidToLuid(&native, &after);
        if (afterError != NO_ERROR || after.Value != luid) return failed(21U, afterError);
        MIB_IF_ROW2 afterInterface{}; afterInterface.InterfaceLuid = after;
        const auto afterInterfaceError = readWindowsInterfaceRow(&afterInterface);
        if (afterInterfaceError != NO_ERROR ||
            afterInterface.InterfaceIndex != interfaceRow.InterfaceIndex ||
            std::memcmp(&afterInterface.InterfaceGuid,&native,sizeof(native)) != 0 ||
            std::wstring_view(afterInterface.Alias) != observedAlias) return failed(24U, afterInterfaceError);
        if (ipv6Absent && !windowsIpv6FamilyAbsent(luid, guid, true)) return failed(22U);
        return {.exact = true, .observedStateSha256 = std::move(digest), .observedStateCanonical = std::move(state),
            .ifIndex = interfaceRow.InterfaceIndex, .mtu = expected.mtu, .metric = interfaceMetric};
    } catch (...) { return failed(23U); }
}
} // namespace devour::agent
#endif
