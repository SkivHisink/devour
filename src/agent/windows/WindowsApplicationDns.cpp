#include "agent/windows/WindowsApplicationDns.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"

#ifdef _WIN32

#include <aclapi.h>
#include <winsvc.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumAdapters = 128U;
constexpr std::size_t MaximumAddresses = 128U;
constexpr std::size_t MaximumIdentityBytes = 4096U;
std::nullopt_t dnsUnavailable(const std::uint32_t step, const std::uint32_t status = 0) noexcept
{
    windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status);
    return std::nullopt;
}

[[nodiscard]] std::optional<WireGuardIpAddress> address(const SOCKADDR_INET& value) noexcept
{
    return direct_lan_detail::address(value);
}

[[nodiscard]] std::optional<WireGuardIpAddress> address(const SOCKET_ADDRESS& value) noexcept
{
    if (!value.lpSockaddr) return std::nullopt;
    SOCKADDR_INET copy{};
    if (value.lpSockaddr->sa_family == AF_INET && value.iSockaddrLength >= static_cast<int>(sizeof(SOCKADDR_IN)))
        std::memcpy(&copy.Ipv4, value.lpSockaddr, sizeof(SOCKADDR_IN));
    else if (value.lpSockaddr->sa_family == AF_INET6 && value.iSockaddrLength >= static_cast<int>(sizeof(SOCKADDR_IN6)))
        std::memcpy(&copy.Ipv6, value.lpSockaddr, sizeof(SOCKADDR_IN6));
    else return std::nullopt;
    return address(copy);
}

[[nodiscard]] bool ordinary(const WireGuardIpAddress& value) noexcept
{
    return direct_lan_detail::ordinaryUnicast(value) &&
        (value.family != WireGuardAddressFamily::Ipv4 ||
            std::ranges::all_of(value.bytes.begin() + 4, value.bytes.end(), [](const auto byte) { return byte == 0U; }));
}

[[nodiscard]] bool physical(const MIB_IF_ROW2& row, const WindowsRasConnectionKind rasKind,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids) noexcept
{
    std::array<std::uint8_t, 16U> guid{};
    std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
    return row.InterfaceLuid.Value && row.InterfaceIndex && row.OperStatus == IfOperStatusUp &&
        std::ranges::any_of(guid, [](const auto byte) { return byte != 0U; }) &&
        std::ranges::find(excludedGuids, guid) == excludedGuids.end() &&
        foreignvpn::classifyVpnInterface(windowsVpnInterfaceFacts(row, rasKind)) ==
            foreignvpn::InterfaceClassification::Underlay;
}

[[nodiscard]] bool sameInterface(const MIB_IF_ROW2& before, const MIB_IF_ROW2& after) noexcept
{
    return before.InterfaceLuid.Value == after.InterfaceLuid.Value &&
        before.InterfaceIndex == after.InterfaceIndex &&
        std::memcmp(&before.InterfaceGuid, &after.InterfaceGuid, sizeof(GUID)) == 0 &&
        before.Type == after.Type && before.TunnelType == after.TunnelType &&
        before.InterfaceAndOperStatusFlags.HardwareInterface == after.InterfaceAndOperStatusFlags.HardwareInterface &&
        std::memcmp(before.Description, after.Description, sizeof(before.Description)) == 0;
}

[[nodiscard]] bool provesSource(const WindowsApplicationDnsAdapter& adapter,
    const WindowsApplicationDnsRoute& route, const WireGuardIpAddress& resolver) noexcept
{
    const auto source = address(route.source);
    const auto nextHop = address(route.route.NextHop);
    const auto destination = address(route.route.DestinationPrefix.Prefix);
    const auto family = resolver.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
    if (!source || !nextHop || !destination || !ordinary(*source) || source->family != resolver.family ||
        nextHop->family != resolver.family || route.route.InterfaceLuid.Value != adapter.interfaceRow.InterfaceLuid.Value ||
        route.route.InterfaceIndex != adapter.interfaceRow.InterfaceIndex || route.route.Loopback ||
        !route.route.ValidLifetime || route.route.DestinationPrefix.Prefix.si_family != family ||
        route.route.DestinationPrefix.PrefixLength > (family == AF_INET ? 32U : 128U) ||
        route.ipInterface.InterfaceLuid.Value != adapter.interfaceRow.InterfaceLuid.Value ||
        route.ipInterface.InterfaceIndex != adapter.interfaceRow.InterfaceIndex ||
        route.ipInterface.Family != family || !route.ipInterface.Connected ||
        direct_lan_detail::network(resolver, route.route.DestinationPrefix.PrefixLength).address != *destination ||
        (!ordinary(*nextHop) && std::ranges::any_of(nextHop->bytes, [](const auto byte) { return byte != 0U; })))
        return false;
    return std::ranges::any_of(adapter.addresses, [&](const auto& assigned) {
        const auto candidate = address(assigned.Address);
        return assigned.InterfaceLuid.Value == adapter.interfaceRow.InterfaceLuid.Value &&
            assigned.InterfaceIndex == adapter.interfaceRow.InterfaceIndex && assigned.ValidLifetime &&
            assigned.DadState == IpDadStatePreferred && !assigned.SkipAsSource && candidate && *candidate == *source;
    });
}

[[nodiscard]] bool bindingLess(const WindowsApplicationDnsBinding& left, const WindowsApplicationDnsBinding& right) noexcept
{
    if (left.underlayLuid != right.underlayLuid) return left.underlayLuid < right.underlayLuid;
    if (left.resolver.family != right.resolver.family) return left.resolver.family < right.resolver.family;
    return left.resolver.bytes < right.resolver.bytes;
}

class SystemApplicationDnsNativeApi final : public IWindowsApplicationDnsNativeApi {
public:
    std::optional<std::vector<WindowsApplicationDnsAdapter>> adapters() noexcept override
    {
        try {
            std::vector<std::uint8_t> storage(16U * 1024U);
            for (unsigned attempt = 0U; attempt != 4U; ++attempt) {
                ULONG size = static_cast<ULONG>(storage.size());
                auto* first = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
                const auto status = GetAdaptersAddresses(AF_UNSPEC,
                    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                    nullptr, first, &size);
                if (status == ERROR_BUFFER_OVERFLOW) {
                    if (!size || size > 2U * 1024U * 1024U) return dnsUnavailable(6400, status);
                    if (attempt == 3U) return dnsUnavailable(6400, status);
                    storage.resize(size); continue;
                }
                if (status != NO_ERROR) return dnsUnavailable(6400, status);
                std::vector<WindowsApplicationDnsAdapter> result;
                for (auto* adapter = first; adapter; adapter = adapter->Next) {
                    if (result.size() >= MaximumAdapters) return std::nullopt;
                    MIB_IF_ROW2 row{};
                    row.InterfaceLuid = adapter->Luid;
                    if (!row.InterfaceLuid.Value) return std::nullopt;
                    const auto interfaceStatus = readWindowsInterfaceRow(&row);
                    if (interfaceStatus != NO_ERROR) return dnsUnavailable(6401, interfaceStatus);
                    if (row.InterfaceLuid.Value != adapter->Luid.Value || row.Type != adapter->IfType ||
                        row.OperStatus != adapter->OperStatus ||
                        (row.InterfaceIndex != adapter->IfIndex && row.InterfaceIndex != adapter->Ipv6IfIndex))
                        return std::nullopt;
                    WindowsApplicationDnsAdapter observation{.interfaceRow = row,
                        .rasKind = windowsReadRasConnectionKind(row)};
                    for (auto* assigned = adapter->FirstUnicastAddress; assigned; assigned = assigned->Next) {
                        if (observation.addresses.size() >= MaximumAddresses) return std::nullopt;
                        const auto parsed = address(assigned->Address);
                        if (!parsed) return std::nullopt;
                        MIB_UNICASTIPADDRESS_ROW entry{};
                        entry.InterfaceLuid = row.InterfaceLuid;
                        entry.InterfaceIndex = row.InterfaceIndex;
                        entry.Address.si_family = parsed->family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
                        if (entry.Address.si_family == AF_INET)
                            std::memcpy(&entry.Address.Ipv4.sin_addr, parsed->bytes.data(), 4U);
                        else std::memcpy(&entry.Address.Ipv6.sin6_addr, parsed->bytes.data(), 16U);
                        entry.ValidLifetime = assigned->ValidLifetime;
                        entry.DadState = assigned->DadState;
                        // The route source still has to equal an assigned preferred address.
                        observation.addresses.push_back(entry);
                    }
                    for (auto* dns = adapter->FirstDnsServerAddress; dns; dns = dns->Next) {
                        if (observation.resolvers.size() >= MaximumWindowsDnsSnapshotServers) return std::nullopt;
                        const auto parsed = address(dns->Address);
                        if (!parsed) return std::nullopt;
                        observation.resolvers.push_back(*parsed);
                    }
                    result.push_back(std::move(observation));
                }
                return result;
            }
        } catch (...) {}
        return std::nullopt;
    }

    std::optional<WindowsApplicationDnsRoute> route(const std::uint64_t interfaceLuid,
        const WireGuardIpAddress& destination) noexcept override
    {
        if (!interfaceLuid || !ordinary(destination)) return std::nullopt;
        WindowsApplicationDnsRoute result;
        NET_LUID luid{};
        luid.Value = interfaceLuid;
        SOCKADDR_INET target{};
        target.si_family = destination.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        if (target.si_family == AF_INET) std::memcpy(&target.Ipv4.sin_addr, destination.bytes.data(), 4U);
        else {
            std::memcpy(&target.Ipv6.sin6_addr, destination.bytes.data(), 16U);
            // A configured link-local resolver is scoped to this exact interface.
            if (destination.bytes[0] == 0xfeU && (destination.bytes[1] & 0xc0U) == 0x80U) {
                NET_IFINDEX index = 0U;
                const auto indexStatus = ConvertInterfaceLuidToIndex(&luid, &index);
                if (indexStatus != NO_ERROR) return dnsUnavailable(6410, indexStatus);
                target.Ipv6.sin6_scope_id = index;
            }
        }
        const auto routeStatus = GetBestRoute2(&luid, 0U, nullptr, &target, 0U, &result.route, &result.source);
        if (routeStatus != NO_ERROR) return dnsUnavailable(6411, routeStatus);
        InitializeIpInterfaceEntry(&result.ipInterface);
        result.ipInterface.InterfaceLuid = luid;
        result.ipInterface.Family = target.si_family;
        const auto ipStatus = GetIpInterfaceEntry(&result.ipInterface);
        if (ipStatus != NO_ERROR) return dnsUnavailable(6412, ipStatus);
        return result;
    }

    std::optional<MIB_IF_ROW2> interfaceRow(const std::uint64_t interfaceLuid) noexcept override
    {
        MIB_IF_ROW2 result{};
        result.InterfaceLuid.Value = interfaceLuid;
        const auto status = readWindowsInterfaceRow(&result);
        if (status != NO_ERROR) return dnsUnavailable(6413, status);
        return result;
    }

    std::optional<WindowsApplicationDnsPolicy> serviceIdentity() noexcept override
    {
        try {
            std::array<wchar_t, MAX_PATH + 1U> directory{};
            const auto length = GetSystemDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
            if (!length) return dnsUnavailable(6420, GetLastError());
            if (length >= directory.size()) return std::nullopt;
            const auto executable = std::filesystem::path(directory.data()) / L"svchost.exe";
            FWP_BYTE_BLOB* rawApplication = nullptr;
            const auto appStatus = FwpmGetAppIdFromFileName0(executable.c_str(), &rawApplication);
            if (appStatus != ERROR_SUCCESS || !rawApplication) return dnsUnavailable(6421, appStatus);
            struct AppId { FWP_BYTE_BLOB* value; ~AppId() { FwpmFreeMemory0(reinterpret_cast<void**>(&value)); } } appId{rawApplication};
            if (!rawApplication->data || !rawApplication->size || rawApplication->size > MaximumIdentityBytes)
                return std::nullopt;
            // A configured service SID must actually be added to the service token.
            const auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (!manager) return dnsUnavailable(6422, GetLastError());
            struct Service { SC_HANDLE value; ~Service() { if (value) CloseServiceHandle(value); } } heldManager{manager};
            const auto service = OpenServiceW(manager, L"Dnscache", SERVICE_QUERY_CONFIG);
            if (!service) return dnsUnavailable(6423, GetLastError());
            Service heldService{service};
            SERVICE_SID_INFO sidInfo{};
            DWORD needed = 0U;
            if (!QueryServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO,
                    reinterpret_cast<LPBYTE>(&sidInfo), sizeof(sidInfo), &needed))
                return dnsUnavailable(6424, GetLastError());
            if (sidInfo.dwServiceSidType != SERVICE_SID_TYPE_UNRESTRICTED &&
                    sidInfo.dwServiceSidType != SERVICE_SID_TYPE_RESTRICTED) return std::nullopt;
            DWORD sidBytes = 0U, domainChars = 0U;
            SID_NAME_USE use{};
            const auto lookupProbe = LookupAccountNameW(nullptr, L"NT SERVICE\\Dnscache", nullptr, &sidBytes, nullptr, &domainChars, &use);
            const auto lookupStatus = lookupProbe ? ERROR_SUCCESS : GetLastError();
            if (lookupStatus != ERROR_INSUFFICIENT_BUFFER) return dnsUnavailable(6425, lookupStatus);
            if (!sidBytes || sidBytes > SECURITY_MAX_SID_SIZE ||
                domainChars > 256U) return std::nullopt;
            std::vector<std::uint8_t> sid(sidBytes);
            std::vector<wchar_t> domain((std::max)(domainChars, 1UL));
            if (!LookupAccountNameW(nullptr, L"NT SERVICE\\Dnscache", sid.data(), &sidBytes,
                    domain.data(), &domainChars, &use)) return dnsUnavailable(6426, GetLastError());
            if (!IsValidSid(sid.data())) return std::nullopt;
            const SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
            if (std::memcmp(GetSidIdentifierAuthority(sid.data()), &ntAuthority, sizeof(ntAuthority)) != 0 ||
                *GetSidSubAuthorityCount(sid.data()) != 6U || *GetSidSubAuthority(sid.data(), 0U) != SECURITY_SERVICE_ID_BASE_RID)
                return std::nullopt;
            EXPLICIT_ACCESSW access{};
            access.grfAccessPermissions = FWP_ACTRL_MATCH_FILTER;
            access.grfAccessMode = GRANT_ACCESS;
            access.grfInheritance = NO_INHERITANCE;
            access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            access.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
            access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid.data());
            ULONG descriptorBytes = 0U;
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            const auto descriptorStatus = BuildSecurityDescriptorW(nullptr, nullptr, 1U, &access, 0U, nullptr, nullptr,
                    &descriptorBytes, &descriptor);
            if (descriptorStatus != ERROR_SUCCESS || !descriptor) return dnsUnavailable(6427, descriptorStatus);
            struct Descriptor { PSECURITY_DESCRIPTOR value; ~Descriptor() { LocalFree(value); } } heldDescriptor{descriptor};
            if (!descriptorBytes || descriptorBytes > MaximumIdentityBytes || !IsValidSecurityDescriptor(descriptor))
                return std::nullopt;
            WindowsApplicationDnsPolicy result;
            result.serviceHostApplicationId.assign(rawApplication->data, rawApplication->data + rawApplication->size);
            const auto* bytes = static_cast<const std::uint8_t*>(descriptor);
            result.dnsCacheUserSecurityDescriptor.assign(bytes, bytes + descriptorBytes);
            return result;
        } catch (...) { return std::nullopt; }
    }
};

} // namespace

std::optional<WindowsApplicationDnsPolicy> readWindowsApplicationDnsPolicy(IWindowsApplicationDnsNativeApi& native,
    const std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids) noexcept
{
    try {
        if (excludedAdapterGuids.empty()) return std::nullopt;
        const auto adapters = native.adapters();
        if (!adapters || adapters->size() > MaximumAdapters) return std::nullopt;
        std::vector<WindowsApplicationDnsBinding> bindings;
        std::vector<std::uint64_t> seen;
        bool configuredPhysicalResolver = false;
        WindowsManagedAwgDiagnosticDetail rejectedRoute;
        for (const auto& adapter : *adapters) {
            const auto luid = adapter.interfaceRow.InterfaceLuid.Value;
            if (!luid || std::ranges::find(seen, luid) != seen.end()) return std::nullopt;
            seen.push_back(luid);
            if (!physical(adapter.interfaceRow, adapter.rasKind, excludedAdapterGuids)) continue;
            if (adapter.resolvers.size() > MaximumWindowsDnsSnapshotServers || adapter.addresses.size() > MaximumAddresses)
                return std::nullopt;
            bool used = false;
            for (const auto& resolver : adapter.resolvers) {
                if (!ordinary(resolver)) continue;
                configuredPhysicalResolver = true;
                WindowsManagedAwgDiagnosticCheckpoint routeCheckpoint;
                const auto route = native.route(luid, resolver);
                if (!route || !provesSource(adapter, *route, resolver)) {
                    if (rejectedRoute.step == WindowsManagedAwgDiagnosticStep::None)
                        rejectedRoute = windowsManagedAwgDiagnosticDetail();
                    continue;
                }
                bindings.push_back({.underlayLuid = luid, .resolver = resolver});
                if (bindings.size() > MaximumWindowsApplicationDnsBindings) return std::nullopt;
                used = true;
            }
            if (used) {
                const auto readback = native.interfaceRow(luid);
                if (!readback || !sameInterface(adapter.interfaceRow, *readback) ||
                    !physical(*readback, adapter.rasKind, excludedAdapterGuids)) return std::nullopt;
            }
        }
        std::ranges::sort(bindings, bindingLess);
        bindings.erase(std::unique(bindings.begin(), bindings.end()), bindings.end());
        if (bindings.empty()) {
            if (configuredPhysicalResolver) {
                windowsManagedAwgDiagnosticFailure(rejectedRoute.step, rejectedRoute.status);
                return std::nullopt;
            }
            return WindowsApplicationDnsPolicy{};
        }
        auto policy = native.serviceIdentity();
        if (!policy || !policy->bindings.empty() || policy->serviceHostApplicationId.empty() ||
            policy->serviceHostApplicationId.size() > MaximumIdentityBytes ||
            policy->dnsCacheUserSecurityDescriptor.empty() ||
            policy->dnsCacheUserSecurityDescriptor.size() > MaximumIdentityBytes) return std::nullopt;
        policy->bindings = std::move(bindings);
        return policy;
    } catch (...) { return std::nullopt; }
}

std::optional<WindowsApplicationDnsPolicy> readWindowsApplicationDnsPolicy(
    const std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids) noexcept
{
    SystemApplicationDnsNativeApi native;
    return readWindowsApplicationDnsPolicy(native, excludedAdapterGuids);
}

std::optional<WindowsApplicationDnsPolicy> readWindowsApplicationDnsServiceIdentity() noexcept
{
    SystemApplicationDnsNativeApi native;
    return native.serviceIdentity();
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsApplicationDnsPermits(const WindowsApplicationDnsPolicy& policy)
{
    if (policy.bindings.empty()) return std::vector<WindowsWfpGuardFilter>{};
    if (policy.bindings.size() > MaximumWindowsApplicationDnsBindings ||
        policy.serviceHostApplicationId.empty() || policy.serviceHostApplicationId.size() > MaximumIdentityBytes ||
        policy.dnsCacheUserSecurityDescriptor.empty() || policy.dnsCacheUserSecurityDescriptor.size() > MaximumIdentityBytes)
        return std::nullopt;
    std::vector<WindowsWfpGuardFilter> result;
    for (const auto& binding : policy.bindings) {
        if (!binding.underlayLuid || !ordinary(binding.resolver)) return std::nullopt;
        for (const std::uint8_t protocol : std::array<std::uint8_t, 2U>{6U, 17U}) {
            WindowsWfpGuardFilter outbound{
                .role = binding.resolver.family == WireGuardAddressFamily::Ipv4
                    ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6,
                .family = binding.resolver.family, .action = WindowsWfpGuardAction::Permit,
                .weight = 10U, .persistent = false, .scopeLuid = binding.underlayLuid,
                .conditions = {
                    {.kind = WindowsWfpGuardConditionKind::ApplicationId, .applicationId = policy.serviceHostApplicationId},
                    {.kind = WindowsWfpGuardConditionKind::UserIdentity,
                        .userSecurityDescriptor = policy.dnsCacheUserSecurityDescriptor},
                    {.kind = WindowsWfpGuardConditionKind::LocalInterface, .integerValue = binding.underlayLuid},
                    {.kind = WindowsWfpGuardConditionKind::NextHopInterface, .integerValue = binding.underlayLuid},
                    {.kind = WindowsWfpGuardConditionKind::RemoteAddress,
                        .addressPrefix = WireGuardIpPrefix{.address = binding.resolver,
                            .prefixLength = static_cast<std::uint8_t>(binding.resolver.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)}},
                    {.kind = WindowsWfpGuardConditionKind::IpProtocol, .integerValue = protocol},
                    {.kind = WindowsWfpGuardConditionKind::RemotePort, .integerValue = 53U},
                },
            };
            auto response = outbound;
            response.conditions[3].kind = WindowsWfpGuardConditionKind::NextHopInterfaceEmpty;
            response.conditions[3].integerValue = 0U;
            response.conditions.push_back({.kind = WindowsWfpGuardConditionKind::ArrivalInterface,
                .integerValue = binding.underlayLuid});
            response.conditions.push_back({.kind = WindowsWfpGuardConditionKind::Flags,
                .integerValue = FWP_CONDITION_FLAG_IS_REAUTHORIZE});
            result.push_back(std::move(outbound));
            result.push_back(std::move(response));
        }
    }
    return result;
}

} // namespace devour::agent

#endif
