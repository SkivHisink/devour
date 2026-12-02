#include "agent/windows/WindowsLanDns.h"

#ifdef _WIN32

#include "agent/windows/WindowsDirectLanPolicy.h"

#include <dsrole.h>
#include <algorithm>
#include <memory>
#include <utility>

namespace devour::agent {
namespace {
using Reason = WindowsLanDnsReason;

bool contains(const WireGuardIpPrefix& prefix, const WireGuardIpAddress& ip) noexcept
{
    return prefix.address.family == ip.family &&
        direct_lan_detail::network(ip, prefix.prefixLength) == prefix;
}

std::optional<std::string> dnsSuffix(std::wstring_view value)
{
    if (!value.empty() && value.back() == L'.') value.remove_suffix(1U);
    if (value.empty() || value.size() > 253U) return {};
    std::string result;
    std::size_t label = 0U;
    for (auto c : value) {
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        if (c == L'.') {
            if (!label || result.back() == '-') return {};
            label = 0U;
        } else {
            if ((!label && c == L'-') || ++label > 63U ||
                !((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-')) return {};
        }
        result.push_back(static_cast<char>(c));
    }
    if (!label || result.back() == '-') return {};
    return result;
}

void appendReverseZones(std::vector<std::string>& result, const WireGuardIpPrefix& prefix)
{
    const bool ipv4 = prefix.address.family == WireGuardAddressFamily::Ipv4;
    const unsigned stride = ipv4 ? 8U : 4U;
    const unsigned bits = ipv4 ? 32U : 128U;
    if (!prefix.prefixLength || prefix.prefixLength >= bits ||
        direct_lan_detail::network(prefix.address, prefix.prefixLength) != prefix) return;
    const unsigned labels = (prefix.prefixLength + stride - 1U) / stride;
    const unsigned count = 1U << (labels * stride - prefix.prefixLength);
    if (count > MaximumWindowsLanDnsNamespaces - result.size()) return;
    for (unsigned i = 0U; i < count; ++i) {
        std::string zone;
        for (unsigned label = labels; label > 0U; --label) {
            unsigned part = ipv4 ? prefix.address.bytes[label - 1U]
                : (prefix.address.bytes[(label - 1U) / 2U] >> ((label % 2U) ? 4U : 0U)) & 0x0fU;
            if (label == labels) part += i;
            if (ipv4) zone += std::to_string(part);
            else zone.push_back("0123456789abcdef"[part]);
            zone.push_back('.');
        }
        zone += ipv4 ? "in-addr.arpa" : "ip6.arpa";
        result.push_back(std::move(zone));
    }
}

std::wstring localJoinedDomain()
{
    PBYTE raw = nullptr;
    const auto status = DsRoleGetPrimaryDomainInformation(nullptr, DsRolePrimaryDomainInfoBasic, &raw);
    const std::unique_ptr<BYTE, decltype(&DsRoleFreeMemory)> value(raw, &DsRoleFreeMemory);
    if (status != ERROR_SUCCESS || !value) return {};
    const auto& info = *reinterpret_cast<const DSROLE_PRIMARY_DOMAIN_INFO_BASIC*>(value.get());
    return info.DomainNameDns ? info.DomainNameDns : L"";
}

std::vector<std::wstring> dnsSearchValue(const wchar_t* path)
{
    std::array<wchar_t, 4096> searchList{};
    DWORD length = sizeof(searchList);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, path, L"SearchList", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            nullptr, searchList.data(), &length) != ERROR_SUCCESS) return {};
    std::vector<std::wstring> result;
    std::wstring_view list(searchList.data());
    while (!list.empty() && result.size() < 64U) {
        auto suffix = list.substr(0U, list.find(L','));
        const auto consumed = suffix.size();
        const auto first = suffix.find_first_not_of(L" \t");
        if (first != std::wstring_view::npos)
            result.emplace_back(suffix.substr(first, suffix.find_last_not_of(L" \t") - first + 1U));
        if (consumed == list.size()) break;
        list.remove_prefix(consumed + 1U);
    }
    return result;
}

std::vector<std::wstring> globalDnsSearchList()
{
    auto configured = dnsSearchValue(L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient");
    return configured.empty()
        ? dnsSearchValue(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters")
        : configured;
}

std::optional<WireGuardIpAddress> reachableDnsSource(
    const SOCKET_ADDRESS& address, const std::uint64_t luid, const std::uint32_t index,
    const std::span<const WireGuardIpAddress> tunnelServers, const std::span<const WireGuardIpPrefix> onLink,
    const WindowsLanDnsRoutePolicy& policy, WireGuardIpAddress& server, Reason& reason)
{
    reason = Reason::InvalidResolver;
    if (!address.lpSockaddr ||
        (address.lpSockaddr->sa_family == AF_INET && address.iSockaddrLength < sizeof(SOCKADDR_IN)) ||
        (address.lpSockaddr->sa_family == AF_INET6 && address.iSockaddrLength < sizeof(SOCKADDR_IN6)) ||
        (address.lpSockaddr->sa_family != AF_INET && address.lpSockaddr->sa_family != AF_INET6)) return {};
    SOCKADDR_INET destination{};
    const auto ipv4 = address.lpSockaddr->sa_family == AF_INET;
    std::memcpy(&destination, address.lpSockaddr, ipv4 ? sizeof(SOCKADDR_IN) : sizeof(SOCKADDR_IN6));
    const auto ip = direct_lan_detail::address(destination);
    if (!ip || !direct_lan_detail::ordinaryUnicast(*ip)) return {};
    if (std::ranges::find(tunnelServers, *ip) != tunnelServers.end()) {
        reason = Reason::ProfileResolver;
        return {};
    }
    if (windowsLanDnsLinkLocal(*ip)) {
        if (destination.Ipv6.sin6_scope_id && destination.Ipv6.sin6_scope_id != index) return {};
        destination.Ipv6.sin6_scope_id = index;
    }
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET source{};
    // NRPT queries are made by Dnscache, with standard Windows route
    // selection. A constrained route alone cannot prove this destination.
    DWORD bestIndex{};
    NET_LUID selectedLuid{}; selectedLuid.Value = luid;
    const auto interfaceStatus = GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&destination), &bestIndex);
    const bool usesUnderlay = interfaceStatus == NO_ERROR && bestIndex == index &&
        GetBestRoute2(&selectedLuid, 0U, nullptr, &destination, 0U, &route, &source) == NO_ERROR &&
        route.InterfaceLuid.Value == luid && route.InterfaceIndex == index &&
        !route.Loopback && route.ValidLifetime;
    if (!usesUnderlay) {
        reason = classifyWindowsLanDnsRoute(*ip, onLink, policy, 0U, false, false);
        if ((interfaceStatus != NO_ERROR || bestIndex == index) && reason == Reason::DifferentInterface)
            reason = Reason::InspectionFailed;
        return {};
    }
    const auto sourceIp = direct_lan_detail::address(source);
    MIB_UNICASTIPADDRESS_ROW row{};
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid.Value = luid;
    row.Address = source;
    const bool preferred = sourceIp && direct_lan_detail::ordinaryUnicast(*sourceIp) &&
        GetUnicastIpAddressEntry(&row) == NO_ERROR && !row.SkipAsSource && row.ValidLifetime &&
        row.DadState == IpDadStatePreferred && row.InterfaceLuid.Value == luid;
    reason = classifyWindowsLanDnsRoute(*ip, onLink, policy, route.DestinationPrefix.PrefixLength,
        usesUnderlay, preferred);
    if (reason != Reason::Admitted) return {};
    server = *ip;
    return sourceIp;
}
}

WindowsLanDnsReason classifyWindowsLanDnsRoute(const WireGuardIpAddress& server,
    const std::span<const WireGuardIpPrefix> onLink, const WindowsLanDnsRoutePolicy& policy,
    const std::uint8_t underlayRouteLength, const bool usesUnderlay, const bool hasPreferredSource) noexcept
{
    std::uint8_t onLinkLength{};
    bool strictOnLink = false;
    for (const auto& prefix : onLink) {
        if (!contains(prefix, server)) continue;
        onLinkLength = (std::max)(onLinkLength, prefix.prefixLength);
        strictOnLink |= policy.routingRulesActive || wireGuardIpPrefixIsLocalLan(prefix);
    }
    // A default or less-specific tunnel route leaves a more specific local
    // subnet reachable. An explicit overlapping tunnel route takes precedence
    // for DNS admission even if an equal-length physical route wins on metric.
    const auto physicalLength = onLinkLength ? onLinkLength : underlayRouteLength;
    if (std::ranges::any_of(policy.tunnelRoutes, [&](const auto& prefix) {
        return prefix.prefixLength && prefix.prefixLength >= physicalLength && contains(prefix, server);
    })) return Reason::SignedTunnelRoute;
    if (std::ranges::any_of(policy.deniedRoutes, [&](const auto& prefix) { return contains(prefix, server); }))
        return Reason::RoutingRule;
    if (!usesUnderlay) return Reason::DifferentInterface;
    if (!hasPreferredSource) return Reason::PreferredSourceUnavailable;
    // Strict without routing rules admits local on-link traffic. Strict with
    // the LAN-enabled rules policy also admits routed RFC1918 and ULA traffic.
    const bool privateRoute = policy.routingRulesActive && !windowsLanDnsLinkLocal(server) &&
        wireGuardIpPrefixIsLocalLan({server,
            server.family == WireGuardAddressFamily::Ipv4 ? std::uint8_t{32U} : std::uint8_t{128U}});
    if (policy.blockingEnabled && !strictOnLink && !privateRoute) return Reason::StrictOutsideLan;
    return Reason::Admitted;
}

bool windowsLanDnsMatches(const std::string_view name, const std::span<const std::string> namespaces) noexcept
{
    return std::ranges::any_of(namespaces, [&](const auto& suffix) {
        return name == suffix || (name.size() > suffix.size() && name.ends_with(suffix) &&
            name[name.size() - suffix.size() - 1U] == '.');
    });
}

bool windowsLanDnsLinkLocal(const WireGuardIpAddress& address) noexcept
{
    return address.family == WireGuardAddressFamily::Ipv6 && address.bytes[0] == 0xfeU &&
        (address.bytes[1] & 0xc0U) == 0x80U;
}

std::vector<std::string> makeWindowsLanDnsNamespaces(const std::wstring_view connectionSuffix,
    const std::span<const std::wstring> adapterSearchList, const std::wstring_view joinedDomain,
    const std::span<const std::wstring> globalSearchList, const std::span<const WireGuardIpPrefix> onLink)
{
    std::vector<std::string> result;
    if (auto name = dnsSuffix(connectionSuffix)) result.push_back(std::move(*name));
    for (const auto& suffix : adapterSearchList) {
        if (auto name = dnsSuffix(suffix)) result.push_back(std::move(*name));
    }
    if (auto domain = dnsSuffix(joinedDomain); domain &&
        (windowsLanDnsMatches(*domain, result) || std::ranges::any_of(result, [&](const auto& suffix) {
            return windowsLanDnsMatches(suffix, std::span(&*domain, 1U));
        }))) {
        result.push_back(*domain);
        if (domain->size() <= 246U) result.push_back("_msdcs." + *domain);
    }
    const auto proven = result;
    for (const auto& suffix : globalSearchList) {
        if (auto name = dnsSuffix(suffix); name && windowsLanDnsMatches(*name, proven))
            result.push_back(std::move(*name));
    }
    if (result.size() > MaximumWindowsLanDnsNamespaces) return {};
    for (const auto& prefix : onLink) appendReverseZones(result, prefix);
    std::ranges::sort(result);
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

WindowsLanDnsDiscovery readWindowsLanDnsBinding(
    const std::uint64_t underlayLuid, const std::span<const WireGuardIpAddress> tunnelServers,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const WindowsLanDnsRoutePolicy& routePolicy) noexcept
{
    try {
        const auto policy = readWindowsDirectLanPolicy(underlayLuid, excludedGuids, true);
        if (!policy) return {.reason = Reason::UnderlayUnavailable};
        NET_LUID luid{}; luid.Value = underlayLuid;
        NET_IFINDEX index{};
        if (ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR || !index)
            return {.reason = Reason::UnderlayUnavailable};
        ULONG size = 16U * 1024U;
        std::vector<std::uint8_t> bytes;
        IP_ADAPTER_ADDRESSES* adapter = nullptr;
        for (unsigned attempt = 0U; attempt < 3U; ++attempt) {
            if (size > 1024U * 1024U) return {};
            bytes.resize(size);
            adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(bytes.data());
            const auto status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                nullptr, adapter, &size);
            if (status == NO_ERROR) break;
            adapter = nullptr;
            if (status != ERROR_BUFFER_OVERFLOW) return {};
        }
        while (adapter && adapter->Luid.Value != underlayLuid) adapter = adapter->Next;
        if (!adapter || adapter->OperStatus != IfOperStatusUp) return {.reason = Reason::AdapterUnavailable};
        WindowsLanDnsBinding result{.interfaceLuid = underlayLuid, .interfaceIndex = index,
            .requiresNoBlocking = !routePolicy.blockingEnabled};
        std::vector<std::wstring> suffixes;
        for (const auto* entry = adapter->FirstDnsSuffix; entry && suffixes.size() < 64U; entry = entry->Next)
            suffixes.emplace_back(entry->String, wcsnlen_s(entry->String, std::size(entry->String)));
        result.namespaces = makeWindowsLanDnsNamespaces(adapter->DnsSuffix ? adapter->DnsSuffix : L"",
            suffixes, localJoinedDomain(), globalDnsSearchList(), policy->prefixes);
        WindowsLanDnsDiscovery decision{.reason = Reason::NoConfiguredResolver,
            .suffixCount = result.namespaces.size()};
        for (const auto* dns = adapter->FirstDnsServerAddress;
             dns && result.servers.size() < MaximumWindowsLanDnsServers; dns = dns->Next) {
            ++decision.candidateCount;
            WireGuardIpAddress server{};
            Reason reason{};
            if (const auto source = reachableDnsSource(dns->Address, underlayLuid, index, tunnelServers,
                    policy->prefixes, routePolicy, server, reason)) {
                if (std::ranges::find(result.servers, server) == result.servers.end())
                    result.servers.push_back(server);
                if (std::ranges::find(result.sourceAddresses, *source) == result.sourceAddresses.end())
                    result.sourceAddresses.push_back(*source);
            } else if (decision.reason != Reason::SignedTunnelRoute) {
                decision.reason = reason;
            }
        }
        decision.serverCount = result.servers.size();
        if (result.servers.empty()) return decision;
        if (result.namespaces.empty()) {
            decision.reason = Reason::NoNamespace;
            return decision;
        }
        decision.reason = Reason::Admitted;
        decision.binding = std::move(result);
        return decision;
    } catch (...) { return {}; }
}

} // namespace devour::agent

#endif
