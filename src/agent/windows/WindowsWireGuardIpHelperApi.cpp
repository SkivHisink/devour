#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsDirectLanPolicy.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsManagedAwgNetworkObserver.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "agent/windows/WindowsRouteDiagnostics.h"
#include "agent/OpenVpnLanProfile.h"
#include "diagnostics/DiagnosticLog.h"

#ifdef _WIN32


#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <limits>
#include <map>
#include <ranges>
#include <set>
#include <stdexcept>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool managedAwgFailure(const std::uint32_t step,
    const std::uint32_t status = 0U) noexcept
{
    return windowsManagedAwgDiagnosticFailure(
        static_cast<WindowsManagedAwgDiagnosticStep>(step), status);
}

template<class Observe>
[[nodiscard]] bool managedAwgAbsenceProbe(Observe&& observe, const bool requireAbsence) noexcept
{
    bool absent = false;
    WindowsManagedAwgDiagnosticDetail failure;
    {
        // An optional absence query can legitimately answer false while the
        // complete dual-stack operation succeeds. Keep its errors provisional.
        WindowsManagedAwgDiagnosticScope probe;
        absent = observe();
        failure = windowsManagedAwgDiagnosticDetail();
    }
    if (!absent && requireAbsence && failure.step != WindowsManagedAwgDiagnosticStep::None)
        (void)windowsManagedAwgDiagnosticFailure(failure.step, failure.status);
    return absent;
}

constexpr std::uint32_t MinimumIpv4Mtu = 576U;
constexpr std::uint32_t MinimumIpv6Mtu = 1280U;
// A process can die between a native creation and its durable receipt. Such
// an unpublished bypass must expire by itself rather than outlive the owner.
constexpr ULONG BypassUnpublishedLifetimeSeconds = 30U;
// Bound the time between creating a provisional route and journaling it.
constexpr std::size_t RoutingRulesBypassChunkSize = 512U;
constexpr std::uint32_t MaximumIpMtu = 65535U;
constexpr std::uint32_t WireGuardRouteMetric = 0U;

// Fixed public native operations; the log carries no addresses, interface IDs,
// DNS values or configuration. Capture the return code before cleanup starts.
enum class IpHelperDiagnosticOperation : std::uint64_t {
    GetInterface = 101U, GetIpInterface, SetIpInterface, CreateAddress,
    DeleteAddress, GetAddress, CreateRoute, DeleteRoute, GetRoute,
    ConvertLuidToGuid, ReadDns, WriteDns, SetRoute = 125U,
};

[[nodiscard]] ULONG diagnosticNativeResult(const ULONG result,
    const IpHelperDiagnosticOperation operation) noexcept
{
    if (result != NO_ERROR) {
        // These calls have no accepted nonzero return. Optional IP Helper
        // lookups are recorded by their caller only after tolerance checks.
        const auto step = operation == IpHelperDiagnosticOperation::ConvertLuidToGuid ? 3401U
            : operation == IpHelperDiagnosticOperation::ReadDns ? 3402U
            : operation == IpHelperDiagnosticOperation::WriteDns ? 3403U : 0U;
        if (step != 0U) (void)managedAwgFailure(step, result);
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, static_cast<std::uint64_t>(operation)},
            {diagnostics::Field::Error, result},
        });
    }
    return result;
}

class DnsInterfaceSettingsOwner final {
public:
    DnsInterfaceSettingsOwner() noexcept
    {
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    }

    DnsInterfaceSettingsOwner(
        const DnsInterfaceSettingsOwner&) = delete;
    DnsInterfaceSettingsOwner& operator=(
        const DnsInterfaceSettingsOwner&) = delete;

    ~DnsInterfaceSettingsOwner()
    {
        if (populated) {
            FreeInterfaceDnsSettings(&settings);
        }
    }

    DNS_INTERFACE_SETTINGS settings{};
    bool populated{false};
};

[[nodiscard]] ADDRESS_FAMILY nativeFamily(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4
        ? AF_INET
        : AF_INET6;
}

[[nodiscard]] std::size_t addressBytes(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4
        ? sizeof(IN_ADDR)
        : sizeof(IN6_ADDR);
}

[[nodiscard]] bool validPrefix(
    const WireGuardIpPrefix& value) noexcept
{
    return value.prefixLength <=
        (value.address.family == WireGuardAddressFamily::Ipv4
             ? 32U
             : 128U);
}

void copyAddress(
    const WireGuardIpAddress& source,
    SOCKADDR_INET& destination) noexcept
{
    destination = {};
    if (source.family == WireGuardAddressFamily::Ipv4) {
        destination.Ipv4.sin_family = AF_INET;
        std::memcpy(
            &destination.Ipv4.sin_addr,
            source.bytes.data(),
            sizeof(IN_ADDR));
        return;
    }
    destination.Ipv6.sin6_family = AF_INET6;
    std::memcpy(
        &destination.Ipv6.sin6_addr,
        source.bytes.data(),
        sizeof(IN6_ADDR));
}

[[nodiscard]] bool addressMatches(
    const SOCKADDR_INET& native,
    const WireGuardIpAddress& expected) noexcept
{
    if (native.si_family != nativeFamily(expected.family)) {
        return false;
    }
    const void* bytes =
        expected.family == WireGuardAddressFamily::Ipv4
        ? static_cast<const void*>(&native.Ipv4.sin_addr)
        : static_cast<const void*>(&native.Ipv6.sin6_addr);
    return std::memcmp(
               bytes,
               expected.bytes.data(),
               addressBytes(expected.family)) == 0;
}

[[nodiscard]] std::optional<WireGuardIpPrefix> nativePrefix(
    const IP_ADDRESS_PREFIX& native) noexcept
{
    WireGuardIpPrefix value{.prefixLength = native.PrefixLength};
    if (native.Prefix.si_family == AF_INET) {
        value.address.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(value.address.bytes.data(), &native.Prefix.Ipv4.sin_addr, sizeof(IN_ADDR));
    } else if (native.Prefix.si_family == AF_INET6) {
        value.address.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(value.address.bytes.data(), &native.Prefix.Ipv6.sin6_addr, sizeof(IN6_ADDR));
    } else return std::nullopt;
    if (!validPrefix(value)) return std::nullopt;
    for (std::size_t bit = value.prefixLength; bit < value.address.bytes.size() * 8U; ++bit)
        if (value.address.bytes[bit / 8U] & (0x80U >> (bit % 8U))) return std::nullopt;
    return value;
}

[[nodiscard]] bool prefixContains(const WireGuardIpPrefix& outer,
    const WireGuardIpPrefix& inner) noexcept
{
    if (outer.address.family != inner.address.family || outer.prefixLength > inner.prefixLength) return false;
    for (std::size_t bit = 0U; bit < outer.prefixLength; ++bit)
        if ((outer.address.bytes[bit / 8U] ^ inner.address.bytes[bit / 8U]) & (0x80U >> (bit % 8U))) return false;
    return true;
}

// Exact CIDR union coverage, with recursion only into branches intersecting a
// bounded witness. No representative IP can hide a different winning route.
[[nodiscard]] bool prefixCovered(const WireGuardIpPrefix& region,
    const std::span<const WireGuardIpPrefix> witnesses) noexcept
{
    bool intersects = false;
    for (const auto& prefix : witnesses) {
        if (prefixContains(prefix, region)) return true;
        intersects = intersects || prefixContains(region, prefix);
    }
    const auto bits = region.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    if (!intersects || region.prefixLength == bits) return false;
    auto lower = region, upper = region;
    ++lower.prefixLength; ++upper.prefixLength;
    upper.address.bytes[region.prefixLength / 8U] |= static_cast<std::uint8_t>(0x80U >> (region.prefixLength % 8U));
    return prefixCovered(lower, witnesses) && prefixCovered(upper, witnesses);
}

[[nodiscard]] std::vector<WireGuardIpPrefix> nonInternetRoutePrefixes()
{
    const auto v4 = [](const std::array<std::uint8_t, 4U> bytes, const std::uint8_t length) {
        WireGuardIpPrefix prefix{.prefixLength = length};
        std::copy(bytes.begin(), bytes.end(), prefix.address.bytes.begin()); return prefix;
    };
    const auto v6 = [](const std::array<std::uint8_t, 16U> bytes, const std::uint8_t length) {
        return WireGuardIpPrefix{.address = {.family = WireGuardAddressFamily::Ipv6, .bytes = bytes},
            .prefixLength = length};
    };
    // Windows keeps these local/non-unicast routes alongside a full tunnel.
    // Their LAN policy remains the existing WFP/excludeLan policy; no public
    // internet prefix is made exempt by this readiness check.
    return {v4({10U}, 8U), v4({172U, 16U}, 12U), v4({192U, 168U}, 16U),
        v4({127U}, 8U), v4({169U, 254U}, 16U), v4({224U}, 4U),
        v4({255U, 255U, 255U, 255U}, 32U), v6({0xfcU}, 7U),
        v6({0xfeU, 0x80U}, 10U), v6({0xffU}, 8U),
        v6({0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U}, 128U)};
}

[[nodiscard]] MIB_UNICASTIPADDRESS_ROW addressRow(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& address) noexcept
{
    MIB_UNICASTIPADDRESS_ROW row{};
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid.Value = interfaceLuid;
    copyAddress(address.address, row.Address);
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = 0xffffffffU;
    row.PreferredLifetime = 0xffffffffU;
    row.OnLinkPrefixLength = address.prefixLength;
    row.SkipAsSource = FALSE;
    // Request the initial Preferred state to avoid a Tentative-only wait.
    //
    // The address belongs to an exclusively owned point-to-point tunnel.
    // Modern Windows can still perform optimistic DAD after this request;
    // DadState remains stack-owned and may differ while the adapter is Down.
    // Readiness therefore requires a Preferred readback after the adapter is
    // Up. A Tentative or Deprecated row is never accepted as active/ready.
    //
    // This is what WireGuard's own Windows implementation does for the same
    // reason. On the read and delete paths the field is either overwritten by
    // the query or ignored.
    row.DadState = IpDadStatePreferred;
    return row;
}

[[nodiscard]] MIB_IPFORWARD_ROW2 routeRow(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& route) noexcept
{
    MIB_IPFORWARD_ROW2 row{};
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid.Value = interfaceLuid;
    copyAddress(route.address, row.DestinationPrefix.Prefix);
    row.DestinationPrefix.PrefixLength = route.prefixLength;
    row.NextHop = {};
    row.NextHop.si_family = nativeFamily(route.address.family);
    row.SitePrefixLength = route.prefixLength;
    row.Metric = WireGuardRouteMetric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Loopback = FALSE;
    row.AutoconfigureAddress = FALSE;
    row.Publish = FALSE;
    row.Immortal = TRUE;
    return row;
}

// Windows defines each 0xffffffff lifetime as infinite. Immortal is not a
// substitute for the lifetime readback and is not required to prove permanence.
[[nodiscard]] bool permanentRoute(const MIB_IPFORWARD_ROW2& row) noexcept
{
    return row.ValidLifetime == 0xffffffffU && row.PreferredLifetime == 0xffffffffU;
}

[[nodiscard]] bool receiptedRouteLifetime(const MIB_IPFORWARD_ROW2& row) noexcept
{
    return permanentRoute(row) || (row.ValidLifetime <= WindowsOwnedRouteUnpublishedLifetimeSeconds &&
        row.PreferredLifetime <= WindowsOwnedRouteUnpublishedLifetimeSeconds);
}

[[nodiscard]] MIB_IPFORWARD_ROW2 lanUnderlayRow(const WindowsLanUnderlayRoute& route) noexcept
{
    auto row = routeRow(route.interfaceLuid, {.address = route.destination, .prefixLength = 32U});
    copyAddress(route.nextHop, row.NextHop);
    row.Metric = route.metric;
    return row;
}

[[nodiscard]] std::uint8_t physicalEndpointPrefixLength(
    const WindowsLanUnderlayRoute& route) noexcept
{
    return route.destination.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
}

[[nodiscard]] MIB_IPFORWARD_ROW2 physicalEndpointRow(
    const WindowsLanUnderlayRoute& route) noexcept
{
    auto row = routeRow(route.interfaceLuid, {
        .address = route.destination,
        .prefixLength = physicalEndpointPrefixLength(route),
    });
    copyAddress(route.nextHop, row.NextHop);
    row.Metric = route.metric;
    return row;
}

// Read-only compatibility with the two historic Devour host-route markers.
// A matching marker permits using the route, never changing/deleting it.
[[nodiscard]] bool useExistingPhysicalEndpointRow(
    WindowsLanUnderlayRoute& route, const MIB_IPFORWARD_ROW2& row) noexcept
{
    const bool compatibleMetric = row.Metric == route.metric ||
        ((route.metric == 0x5242U || route.metric == WindowsBypassRouteMetric) &&
            (row.Metric == 0x5242U || row.Metric == WindowsBypassRouteMetric));
    if (row.InterfaceLuid.Value != route.interfaceLuid ||
        row.DestinationPrefix.PrefixLength != physicalEndpointPrefixLength(route) ||
        !addressMatches(row.DestinationPrefix.Prefix, route.destination) ||
        !addressMatches(row.NextHop, route.nextHop) || !compatibleMetric ||
        row.Protocol != MIB_IPPROTO_NETMGMT || !permanentRoute(row)) return false;
    route.metric = row.Metric;
    return true;
}

[[nodiscard]] MIB_IPFORWARD_ROW2 bypassRow(const WindowsBypassRoute& route) noexcept
{
    auto row = routeRow(route.interfaceLuid, route.prefix);
    copyAddress(route.nextHop, row.NextHop);
    row.Metric = route.metric;
    return row;
}

[[nodiscard]] bool validBypassRoute(const WindowsBypassRoute& route) noexcept
{
    return route.interfaceLuid != 0U && route.metric == WindowsBypassRouteMetric &&
        route.prefix.address.family == WireGuardAddressFamily::Ipv4 &&
        route.prefix.prefixLength >= 1U && route.prefix.prefixLength <= 32U &&
        route.nextHop.family == WireGuardAddressFamily::Ipv4 &&
        std::all_of(route.nextHop.bytes.begin() + 4, route.nextHop.bytes.end(),
            [](const std::uint8_t value) { return value == 0U; });
}

struct BypassRouteLess {
    bool operator()(const WindowsBypassRoute& left, const WindowsBypassRoute& right) const noexcept
    {
        return windowsBypassRouteIdentity(left) < windowsBypassRouteIdentity(right);
    }
};

[[nodiscard]] bool validRoutingRulesBypassRoute(const WindowsBypassRoute& route) noexcept
{
    if (!validBypassRoute(route) || route.prefix.prefixLength < 2U ||
        route.interfaceLuid >= WindowsOpenVpnLanBootstrapLuid) return false;
    const auto& bytes = route.prefix.address.bytes;
    if (std::ranges::any_of(bytes.begin() + 4, bytes.end(), [](auto byte) { return byte != 0U; })) return false;
    for (std::size_t bit = route.prefix.prefixLength; bit < 32U; ++bit) {
        if ((bytes[bit / 8U] & (0x80U >> (bit % 8U))) != 0U) return false;
    }
    return true;
}

[[nodiscard]] std::optional<MIB_IF_ROW2> activeBypassInterface(
    IWindowsIpHelperNativeApi& api, const std::uint64_t luid) noexcept
{
    MIB_IF_ROW2 identity{};
    identity.InterfaceLuid.Value = luid;
    const GUID empty{};
    if (api.getIfEntry(&identity) != NO_ERROR || identity.InterfaceLuid.Value != luid ||
        identity.OperStatus != IfOperStatusUp ||
        std::memcmp(&identity.InterfaceGuid, &empty, sizeof(GUID)) == 0) return std::nullopt;
    return identity;
}

[[nodiscard]] bool bypassRowMatches(const MIB_IPFORWARD_ROW2& row, const WindowsBypassRoute& route) noexcept
{
    return row.InterfaceLuid.Value == route.interfaceLuid &&
        row.DestinationPrefix.PrefixLength == route.prefix.prefixLength &&
        addressMatches(row.DestinationPrefix.Prefix, route.prefix.address) &&
        addressMatches(row.NextHop, route.nextHop) && row.Metric == route.metric &&
        row.Protocol == MIB_IPPROTO_NETMGMT;
}

[[nodiscard]] bool physicalLanUnderlay(const MIB_IF_ROW2& row,
    WindowsManagedAwgDiagnosticDetail* failure = nullptr) noexcept
{
    return isWindowsRoutedUnderlayInterface(row, failure);
}

[[nodiscard]] WireGuardIpAddress fromIpv4(const SOCKADDR_INET& address) noexcept
{
    WireGuardIpAddress result;
    result.family = WireGuardAddressFamily::Ipv4;
    if (address.si_family == AF_INET) std::memcpy(result.bytes.data(), &address.Ipv4.sin_addr, 4U);
    return result;
}

[[nodiscard]] WireGuardIpAddress fromNativeAddress(
    const SOCKADDR_INET& address,
    const WireGuardAddressFamily family) noexcept
{
    WireGuardIpAddress result;
    result.family = family;
    if (family == WireGuardAddressFamily::Ipv4 && address.si_family == AF_INET) {
        std::memcpy(result.bytes.data(), &address.Ipv4.sin_addr, sizeof(IN_ADDR));
    } else if (family == WireGuardAddressFamily::Ipv6 && address.si_family == AF_INET6) {
        std::memcpy(result.bytes.data(), &address.Ipv6.sin6_addr, sizeof(IN6_ADDR));
    }
    return result;
}

[[nodiscard]] bool deletionSucceeded(
    const ULONG status) noexcept
{
    return status == NO_ERROR ||
        status == ERROR_NOT_FOUND ||
        status == ERROR_FILE_NOT_FOUND;
}

[[nodiscard]] bool missingObject(
    const ULONG status) noexcept
{
    return status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND;
}

[[nodiscard]] ULONG deleteRouteWithDiagnostics(IWindowsIpHelperNativeApi& native,
    const MIB_IPFORWARD_ROW2& row, const std::uint64_t operation) noexcept
{
    const bool defaultRoute = row.DestinationPrefix.PrefixLength <= 1U &&
        (row.DestinationPrefix.Prefix.si_family == AF_INET || row.DestinationPrefix.Prefix.si_family == AF_INET6);
    // LUID is the native route key. Index may be unavailable on an already
    // removed interface; diagnostics must not add a fresh native call here.
    const auto index = row.InterfaceIndex;
    const auto record = [&](const bool busy, const ULONG status) {
        if (!defaultRoute) return;
        const auto context = windowsRouteDiagnosticContext;
        diagnostics::record(diagnostics::Event::RouteWithdrawal, {
            {diagnostics::Field::Operation, operation},
            {diagnostics::Field::RouteReason, static_cast<std::uint64_t>(context.reason)},
            {diagnostics::Field::InterfaceLuid, row.InterfaceLuid.Value},
            {diagnostics::Field::InterfaceIndex, index},
            {diagnostics::Field::Epoch, context.generation},
            {diagnostics::Field::RoleGeneration, context.roleGeneration},
            {diagnostics::Field::AddressFamily, row.DestinationPrefix.Prefix.si_family == AF_INET ? 4U : 6U},
            {diagnostics::Field::PrefixLength, row.DestinationPrefix.PrefixLength},
            {diagnostics::Field::Busy, busy},
            {diagnostics::Field::SystemError, status},
            {diagnostics::Field::Success, !busy && deletionSucceeded(status)},
        });
    };
    record(true, NO_ERROR);
    const auto status = native.deleteRoute(&row);
    record(false, status);
    return status;
}

[[nodiscard]] bool mtuInRange(
    const WireGuardAddressFamily family,
    const std::uint32_t mtu) noexcept
{
    const std::uint32_t minimum =
        family == WireGuardAddressFamily::Ipv4
        ? MinimumIpv4Mtu
        : MinimumIpv6Mtu;
    return mtu >= minimum && mtu <= MaximumIpMtu;
}

[[nodiscard]] bool dnsSnapshotBounded(
    const WindowsWireGuardNetworkSnapshot& snapshot) noexcept
{
    return snapshot.dnsServers.size() <=
            MaximumWindowsDnsSnapshotServers &&
        snapshot.profileDnsServers.size() <=
            MaximumWindowsDnsSnapshotServers;
}

[[nodiscard]] bool sameDnsWithinFamilies(
    const std::vector<WireGuardIpAddress>& actual,
    const std::vector<WireGuardIpAddress>& expected)
{
    // Windows may reorder or deduplicate a published per-family DNS list.
    // Compare canonical sets at observation only; writes retain input order.
    const auto canonical = [](const auto& values) {
        auto result = values;
        std::ranges::sort(result, [](const auto& a, const auto& b) {
            return a.family != b.family ? a.family < b.family : a.bytes < b.bytes;
        });
        result.erase(std::unique(result.begin(), result.end()), result.end());
        return result;
    };
    return canonical(actual) == canonical(expected);
}

void canonicalizeDnsFamilies(std::vector<WireGuardIpAddress>& values)
{
    // SetInterfaceDnsSettings takes separate per-stack lists. It cannot encode
    // priority across the two families; preserve priority within each stack.
    std::stable_partition(values.begin(), values.end(), [](const auto& value) {
        return value.family == WireGuardAddressFamily::Ipv4;
    });
}

void recordDnsReadback(const WindowsWireGuardNetworkSnapshot* actual,
    const WindowsWireGuardNetworkSnapshot& expected, const std::uint64_t stage,
    const std::uint64_t elapsedMs, const std::uint64_t attempt) noexcept
{
    const auto countFamily = [](const auto& values, const auto family) {
        return static_cast<std::uint64_t>(std::count_if(values.begin(), values.end(),
            [family](const auto& value) { return value.family == family; }));
    };
    // Six bounded 6-bit counts: effective v4/v6, profile v4/v6, expected v4/v6.
    // Flags describe equality only; no DNS address or string enters diagnostics.
    const auto counts =
        (actual ? countFamily(actual->dnsServers, WireGuardAddressFamily::Ipv4) : 0U) |
        ((actual ? countFamily(actual->dnsServers, WireGuardAddressFamily::Ipv6) : 0U) << 6U) |
        ((actual ? countFamily(actual->profileDnsServers, WireGuardAddressFamily::Ipv4) : 0U) << 12U) |
        ((actual ? countFamily(actual->profileDnsServers, WireGuardAddressFamily::Ipv6) : 0U) << 18U) |
        (countFamily(expected.dnsServers, WireGuardAddressFamily::Ipv4) << 24U) |
        (countFamily(expected.dnsServers, WireGuardAddressFamily::Ipv6) << 30U);
    const auto flags = actual ? 1U |
        (actual->dnsServers == expected.dnsServers ? 2U : 0U) |
        (actual->profileDnsServers == expected.profileDnsServers ? 4U : 0U) |
        (sameDnsWithinFamilies(actual->dnsServers, expected.dnsServers) ? 8U : 0U) |
        (sameDnsWithinFamilies(actual->profileDnsServers, expected.profileDnsServers) ? 16U : 0U) : 0U;
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 118U},
        {diagnostics::Field::ProbeStage, stage},
        {diagnostics::Field::Count, counts},
        {diagnostics::Field::Error, flags},
        {diagnostics::Field::DurationMilliseconds, elapsedMs},
        {diagnostics::Field::RetryAttempt, attempt},
    });
}

// A successful SetInterfaceDnsSettings can precede publication to the read API
// on a newly created interface. Wait only at the write boundary, never weaken
// normal observation, and never accept a different interface or a partial list.
[[nodiscard]] bool writeDnsAndConfirm(IWindowsIpHelperNativeApi& api,
    const std::uint64_t interfaceLuid, const WindowsWireGuardNetworkSnapshot& expected,
    const bool ipv6Absent)
{
    MIB_IF_ROW2 before{};
    before.InterfaceLuid.Value = interfaceLuid;
    const GUID empty{};
    const auto beforeStatus = api.getIfEntry(&before);
    if (beforeStatus != NO_ERROR || before.InterfaceLuid.Value != interfaceLuid ||
        std::memcmp(&before.InterfaceGuid, &empty, sizeof(empty)) == 0 ||
        !api.writeDnsForPlan(interfaceLuid, expected, ipv6Absent)) return managedAwgFailure(3420U, beforeStatus);

    const auto started = std::chrono::steady_clock::now();
    const auto deadline = started + std::chrono::seconds(2);
    std::uint64_t attempt = 0U;
    for (;;) {
        ++attempt;
        const auto observed = api.readDnsForPlan(interfaceLuid, ipv6Absent);
        MIB_IF_ROW2 current{};
        current.InterfaceLuid.Value = interfaceLuid;
        const auto currentStatus = api.getIfEntry(&current);
        if (currentStatus != NO_ERROR || current.InterfaceLuid.Value != interfaceLuid ||
            std::memcmp(&current.InterfaceGuid, &before.InterfaceGuid, sizeof(GUID)) != 0) {
            recordDnsReadback(nullptr, expected, 4U, 0U, attempt);
            return managedAwgFailure(3421U, currentStatus);
        }
        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
            std::chrono::milliseconds>(now - started).count());
        if (observed && dnsSnapshotBounded(*observed) &&
            sameDnsWithinFamilies(observed->dnsServers, expected.dnsServers) &&
            sameDnsWithinFamilies(observed->profileDnsServers, expected.profileDnsServers)) {
            if (attempt > 1U) recordDnsReadback(&*observed, expected, 2U, elapsed, attempt);
            return true;
        }
        if (attempt == 1U || now >= deadline) {
            recordDnsReadback(observed ? &*observed : nullptr, expected,
                now >= deadline ? 3U : 1U, elapsed, attempt);
        }
        if (!observed || !dnsSnapshotBounded(*observed) || now >= deadline) return managedAwgFailure(3422U);
        std::this_thread::sleep_until(std::min(deadline, now + std::chrono::milliseconds(50)));
    }
}

[[nodiscard]] std::vector<std::wstring_view>
splitDnsTokens(const std::wstring_view value)
{
    std::vector<std::wstring_view> tokens;
    std::size_t offset = 0U;
    while (offset < value.size()) {
        while (offset < value.size() &&
               (value[offset] == L',' ||
                std::iswspace(value[offset]) != 0)) {
            ++offset;
        }
        const std::size_t start = offset;
        while (offset < value.size() &&
               value[offset] != L',' &&
               std::iswspace(value[offset]) == 0) {
            ++offset;
        }
        if (offset > start) {
            tokens.push_back(value.substr(start, offset - start));
        }
    }
    return tokens;
}

[[nodiscard]] bool appendDnsAddress(
    const std::wstring_view token,
    std::vector<WireGuardIpAddress>& output)
{
    if (token.empty() || token.size() >= 64U ||
        output.size() >= MaximumWindowsDnsSnapshotServers) {
        return false;
    }
    const std::wstring terminated(token);
    WireGuardIpAddress address;
    IN_ADDR ipv4{};
    if (InetPtonW(AF_INET, terminated.c_str(), &ipv4) == 1) {
        address.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(
            address.bytes.data(), &ipv4, sizeof(ipv4));
    } else {
        IN6_ADDR ipv6{};
        if (InetPtonW(
                AF_INET6, terminated.c_str(), &ipv6) != 1) {
            return false;
        }
        address.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(
            address.bytes.data(), &ipv6, sizeof(ipv6));
    }
    output.push_back(address);
    return true;
}

[[nodiscard]] bool applyDnsFamily(
    const GUID& interfaceGuid,
    const WindowsWireGuardNetworkSnapshot& snapshot,
    const WireGuardAddressFamily family) noexcept
{
    const auto nameServers =
        formatWindowsDnsServerList(
            snapshot.dnsServers, family);
    const auto profileServers =
        formatWindowsDnsServerList(
            snapshot.profileDnsServers, family);
    if (!nameServers.has_value() ||
        !profileServers.has_value()) {
        return false;
    }

    std::wstring names = *nameServers;
    std::wstring profiles = *profileServers;
    DNS_INTERFACE_SETTINGS settings{};
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags =
        DNS_SETTING_NAMESERVER |
        DNS_SETTING_PROFILE_NAMESERVER;
    if (family == WireGuardAddressFamily::Ipv6) {
        settings.Flags |= DNS_SETTING_IPV6;
    }
    settings.NameServer = names.data();
    settings.ProfileNameServer = profiles.data();
    return diagnosticNativeResult(SetInterfaceDnsSettings(
               interfaceGuid, &settings), IpHelperDiagnosticOperation::WriteDns) == NO_ERROR;
}

} // namespace

std::optional<WindowsWireGuardNetworkSnapshot> readWindowsDnsSnapshotByFamily(
    const WindowsDnsFamilyReader& readFamily, const bool ipv6FamilyAbsent) noexcept
{
    try {
        if (!readFamily) return std::nullopt;
        WindowsWireGuardNetworkSnapshot result;
        for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
            if (family == WireGuardAddressFamily::Ipv6 && ipv6FamilyAbsent) continue;
            const auto settings = readFamily(family == WireGuardAddressFamily::Ipv6
                ? static_cast<std::uint64_t>(DNS_SETTING_IPV6) : 0U);
            if (!settings || !dnsSnapshotBounded(*settings) ||
                !std::ranges::all_of(settings->dnsServers, [family](const auto& value) { return value.family == family; }) ||
                !std::ranges::all_of(settings->profileDnsServers, [family](const auto& value) { return value.family == family; }) ||
                result.dnsServers.size() + settings->dnsServers.size() > MaximumWindowsDnsSnapshotServers ||
                result.profileDnsServers.size() + settings->profileDnsServers.size() > MaximumWindowsDnsSnapshotServers) {
                return std::nullopt;
            }
            result.dnsServers.insert(result.dnsServers.end(), settings->dnsServers.begin(), settings->dnsServers.end());
            result.profileDnsServers.insert(result.profileDnsServers.end(), settings->profileDnsServers.begin(), settings->profileDnsServers.end());
        }
        return result;
    } catch (...) { return std::nullopt; }
}

bool isWindowsRoutedUnderlayInterface(const MIB_IF_ROW2& row) noexcept
{
    return isWindowsRoutedUnderlayInterface(row, nullptr);
}

bool isWindowsRoutedUnderlayInterface(const MIB_IF_ROW2& row,
    WindowsManagedAwgDiagnosticDetail* failure) noexcept
{
    WindowsManagedAwgDiagnosticDetail rasFailure;
    const auto rasKind = windowsReadRasConnectionKind(row, failure ? &rasFailure : nullptr);
    const bool underlay = isWindowsRoutedUnderlayInterface(row, rasKind);
    if (failure) {
        *failure = {};
        // A down, filtered or explicitly identified foreign interface would
        // remain ineligible even if RAS worked. Attribute only a decisive
        // unknown-PPP rejection to its captured native classification error.
        if (!underlay && rasKind == WindowsRasConnectionKind::Unknown &&
            rasFailure.step != WindowsManagedAwgDiagnosticStep::None &&
            isWindowsRoutedUnderlayInterface(row, WindowsRasConnectionKind::Broadband))
            *failure = rasFailure;
    }
    return underlay;
}

bool isWindowsRoutedUnderlayInterface(const MIB_IF_ROW2& row, const WindowsRasConnectionKind rasKind) noexcept
{
    return foreignvpn::classifyVpnInterface(windowsVpnInterfaceFacts(row, rasKind)) ==
        foreignvpn::InterfaceClassification::Underlay && row.InterfaceLuid.Value != 0U && row.OperStatus == IfOperStatusUp &&
        row.Type != IF_TYPE_SOFTWARE_LOOPBACK &&
        !row.InterfaceAndOperStatusFlags.FilterInterface &&
        !row.InterfaceAndOperStatusFlags.Paused &&
        !row.InterfaceAndOperStatusFlags.NotMediaConnected &&
        row.MediaConnectState != MediaConnectStateDisconnected;
}

bool windowsIpv6FamilyAbsent(const std::uint64_t luid,
    const std::array<std::uint8_t, 16U>& guid, IWindowsIpHelperNativeApi& native,
    const bool requireAbsence) noexcept
{
    const auto observe = [&]() noexcept {
        try {
            if (!luid || std::ranges::all_of(guid, [](const auto byte) { return byte == 0U; })) return false;
            MIB_IF_ROW2 before{};
            before.InterfaceLuid.Value = luid;
            const auto beforeStatus = native.getIfEntry(&before);
            if (beforeStatus != NO_ERROR || before.InterfaceLuid.Value != luid ||
                std::memcmp(&before.InterfaceGuid, guid.data(), guid.size()) != 0) return managedAwgFailure(3451U, beforeStatus);
            MIB_IPINTERFACE_ROW ipv6{};
            InitializeIpInterfaceEntry(&ipv6);
            ipv6.Family = AF_INET6; ipv6.InterfaceLuid.Value = luid;
            const auto ipv6Status = native.getIpInterface(&ipv6);
            if (ipv6Status != ERROR_NOT_FOUND)
                return ipv6Status == NO_ERROR ? false : managedAwgFailure(3452U, ipv6Status);
            MIB_IPINTERFACE_ROW ipv4{};
            InitializeIpInterfaceEntry(&ipv4);
            ipv4.Family = AF_INET; ipv4.InterfaceLuid.Value = luid;
            const auto ipv4Status = native.getIpInterface(&ipv4);
            if (ipv4Status != NO_ERROR || ipv4.InterfaceLuid.Value != luid || ipv4.Family != AF_INET)
                return managedAwgFailure(3453U, ipv4Status);
            const auto rows = native.ipInterfaceSnapshot();
            if (!rows || rows->size() > 65536U) return false;
            unsigned ipv4Rows = 0U;
            for (const auto& row : *rows) {
                if (!row.InterfaceLuid.Value || (row.Family != AF_INET && row.Family != AF_INET6)) return false;
                if (row.InterfaceLuid.Value != luid) continue;
                if (row.Family == AF_INET6) return false;
                ++ipv4Rows;
            }
            if (ipv4Rows != 1U) return false;
            MIB_IF_ROW2 after{};
            after.InterfaceLuid.Value = luid;
            const auto afterStatus = native.getIfEntry(&after);
            return (afterStatus == NO_ERROR && after.InterfaceLuid.Value == luid &&
                after.InterfaceIndex == before.InterfaceIndex &&
                std::memcmp(&after.InterfaceGuid, guid.data(), guid.size()) == 0) || managedAwgFailure(3454U, afterStatus);
        } catch (...) { return false; }
    };
    return managedAwgAbsenceProbe(observe, requireAbsence);
}

bool windowsIpv6FamilyAbsent(const std::uint64_t luid,
    const std::array<std::uint8_t, 16U>& guid, const bool requireAbsence) noexcept
{
    WindowsSystemIpHelperNativeApi native;
    return windowsIpv6FamilyAbsent(luid, guid, native, requireAbsence);
}

WindowsSystemIpHelperNativeApi::WindowsSystemIpHelperNativeApi(
    const ReadRoute readRoute) noexcept
    : readRoute_(readRoute ? readRoute : &GetIpForwardEntry2)
{
}

std::optional<std::vector<MIB_IPINTERFACE_ROW>>
WindowsSystemIpHelperNativeApi::ipInterfaceSnapshot() noexcept
{
    try {
        PMIB_IPINTERFACE_TABLE raw = nullptr;
        const auto status = GetIpInterfaceTable(AF_UNSPEC, &raw);
        if (status != NO_ERROR || !raw) { (void)managedAwgFailure(3410U, status); return std::nullopt; }
        const std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
        if (table->NumEntries > 65536U) return std::nullopt;
        return std::vector<MIB_IPINTERFACE_ROW>(table->Table, table->Table + table->NumEntries);
    } catch (...) { return std::nullopt; }
}

std::optional<std::vector<MIB_IPFORWARD_ROW2>>
WindowsSystemIpHelperNativeApi::routeSnapshot() noexcept
{
    try {
        PMIB_IPFORWARD_TABLE2 raw = nullptr;
        const auto status = GetIpForwardTable2(AF_UNSPEC, &raw);
        if (status != NO_ERROR || !raw) { (void)managedAwgFailure(3411U, status); return std::nullopt; }
        const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
        if (table->NumEntries > MaximumWindowsRouteTableEntries) return std::nullopt;
        return std::vector<MIB_IPFORWARD_ROW2>(table->Table, table->Table + table->NumEntries);
    } catch (...) { return std::nullopt; }
}

std::optional<std::vector<MIB_UNICASTIPADDRESS_ROW>>
WindowsSystemIpHelperNativeApi::unicastSnapshot(const std::uint64_t interfaceLuid) noexcept
{
    try {
        PMIB_UNICASTIPADDRESS_TABLE raw = nullptr;
        const auto status = GetUnicastIpAddressTable(AF_UNSPEC, &raw);
        if (status != NO_ERROR || !raw) return std::nullopt;
        const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
        if (table->NumEntries > 65536U) return std::nullopt;
        std::vector<MIB_UNICASTIPADDRESS_ROW> result;
        for (ULONG index = 0; index < table->NumEntries; ++index) {
            const auto& row = table->Table[index];
            if (row.InterfaceLuid.Value != interfaceLuid) continue;
            if (result.size() == 256U) return std::nullopt;
            result.push_back(row);
        }
        return result;
    } catch (...) { return std::nullopt; }
}

std::optional<std::vector<WireGuardIpAddress>>
parseWindowsDnsServerList(
    const std::wstring_view value) noexcept
{
    try {
        std::vector<WireGuardIpAddress> servers;
        const auto tokens = splitDnsTokens(value);
        servers.reserve(tokens.size());
        for (const auto token : tokens) {
            if (!appendDnsAddress(token, servers)) {
                return std::nullopt;
            }
        }
        return servers;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::wstring> formatWindowsDnsServerList(
    const std::span<const WireGuardIpAddress> servers,
    const WireGuardAddressFamily family) noexcept
{
    try {
        if (servers.size() > MaximumWindowsDnsSnapshotServers) {
            return std::nullopt;
        }
        std::wstring result;
        for (const auto& server : servers) {
            if (server.family != family) {
                continue;
            }
            std::array<wchar_t, INET6_ADDRSTRLEN> buffer{};
            if (InetNtopW(
                    nativeFamily(family),
                    const_cast<std::uint8_t*>(
                        server.bytes.data()),
                    buffer.data(),
                    static_cast<DWORD>(buffer.size())) == nullptr) {
                const auto nativeError = static_cast<std::uint32_t>(WSAGetLastError());
                (void)managedAwgFailure(3404U, nativeError);
                return std::nullopt;
            }
            if (!result.empty()) {
                result.push_back(L',');
            }
            result.append(buffer.data());
        }
        return result;
    } catch (...) {
        return std::nullopt;
    }
}

ULONG WindowsSystemIpHelperNativeApi::getIfEntry(
    MIB_IF_ROW2* row) noexcept
{
    return diagnosticNativeResult(readWindowsInterfaceRow(row), IpHelperDiagnosticOperation::GetInterface);
}

ULONG WindowsSystemIpHelperNativeApi::getIpInterface(
    MIB_IPINTERFACE_ROW* row) noexcept
{
    const ULONG result = GetIpInterfaceEntry(row);
    // An interface without an IPv6 stack (IPv6 disabled) answers its IPv6
    // query with ERROR_NOT_FOUND. That is how ipv6Absent() and capture()
    // detect it, several times a second while a tunnel is checked, so it is
    // an expected answer rather than a failure worth a log line.
    if (result == ERROR_NOT_FOUND && row != nullptr && row->Family == AF_INET6) {
        return result;
    }
    return diagnosticNativeResult(result, IpHelperDiagnosticOperation::GetIpInterface);
}

ULONG WindowsSystemIpHelperNativeApi::setIpInterface(
    MIB_IPINTERFACE_ROW* row) noexcept
{
    return diagnosticNativeResult(SetIpInterfaceEntry(row), IpHelperDiagnosticOperation::SetIpInterface);
}

ULONG WindowsSystemIpHelperNativeApi::createAddress(
    const MIB_UNICASTIPADDRESS_ROW* row) noexcept
{
    return diagnosticNativeResult(CreateUnicastIpAddressEntry(row), IpHelperDiagnosticOperation::CreateAddress);
}

ULONG WindowsSystemIpHelperNativeApi::deleteAddress(
    const MIB_UNICASTIPADDRESS_ROW* row) noexcept
{
    return diagnosticNativeResult(DeleteUnicastIpAddressEntry(row), IpHelperDiagnosticOperation::DeleteAddress);
}

ULONG WindowsSystemIpHelperNativeApi::getAddress(
    MIB_UNICASTIPADDRESS_ROW* row) noexcept
{
    return diagnosticNativeResult(GetUnicastIpAddressEntry(row), IpHelperDiagnosticOperation::GetAddress);
}

ULONG WindowsSystemIpHelperNativeApi::createRoute(
    const MIB_IPFORWARD_ROW2* row) noexcept
{
    return diagnosticNativeResult(CreateIpForwardEntry2(row), IpHelperDiagnosticOperation::CreateRoute);
}

ULONG WindowsSystemIpHelperNativeApi::setRoute(const MIB_IPFORWARD_ROW2* row) noexcept
{
    return diagnosticNativeResult(SetIpForwardEntry2(row), IpHelperDiagnosticOperation::SetRoute);
}

ULONG WindowsSystemIpHelperNativeApi::deleteRoute(
    const MIB_IPFORWARD_ROW2* row) noexcept
{
    return diagnosticNativeResult(DeleteIpForwardEntry2(row), IpHelperDiagnosticOperation::DeleteRoute);
}

ULONG WindowsSystemIpHelperNativeApi::getRoute(
    MIB_IPFORWARD_ROW2* row) noexcept
{
    const ULONG result = readRoute_(row);
    // A lookup also asks whether an optional/borrowed row exists and whether
    // cleanup is already complete. Absence is an ordinary answer; callers
    // that require a row still reject this exact status and log their stage.
    if (result == ERROR_NOT_FOUND || result == ERROR_FILE_NOT_FOUND) return result;
    return diagnosticNativeResult(result, IpHelperDiagnosticOperation::GetRoute);
}

std::optional<WindowsWireGuardNetworkSnapshot>
WindowsSystemIpHelperNativeApi::readDns(
    const std::uint64_t interfaceLuid) noexcept
{
    MIB_IF_ROW2 row{}; row.InterfaceLuid.Value = interfaceLuid;
    const auto status = getIfEntry(&row);
    if (status != NO_ERROR) { (void)managedAwgFailure(3405U, status); return std::nullopt; }
    std::array<std::uint8_t, 16U> guid{};
    std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
    return readDnsForPlan(interfaceLuid, windowsIpv6FamilyAbsent(interfaceLuid, guid, *this));
}

std::optional<WindowsWireGuardNetworkSnapshot>
WindowsSystemIpHelperNativeApi::readDnsForPlan(const std::uint64_t interfaceLuid,
    const bool ipv6Absent) noexcept
{
    try {
        if (interfaceLuid == 0U) {
            return std::nullopt;
        }
        NET_LUID luid{};
        luid.Value = interfaceLuid;
        GUID interfaceGuid{};
        if (diagnosticNativeResult(ConvertInterfaceLuidToGuid(
                &luid, &interfaceGuid), IpHelperDiagnosticOperation::ConvertLuidToGuid) != NO_ERROR) {
            return std::nullopt;
        }
        return readWindowsDnsSnapshotByFamily([&interfaceGuid](const std::uint64_t flags)
            -> std::optional<WindowsWireGuardNetworkSnapshot> {
            DnsInterfaceSettingsOwner settings;
            settings.settings.Flags = flags;
            if (diagnosticNativeResult(GetInterfaceDnsSettings(interfaceGuid, &settings.settings),
                    IpHelperDiagnosticOperation::ReadDns) != NO_ERROR) return std::nullopt;
            settings.populated = true;
            const auto names = parseWindowsDnsServerList(settings.settings.NameServer
                ? std::wstring_view(settings.settings.NameServer) : std::wstring_view{});
            const auto profiles = parseWindowsDnsServerList(settings.settings.ProfileNameServer
                ? std::wstring_view(settings.settings.ProfileNameServer) : std::wstring_view{});
            if (!names || !profiles) return std::nullopt;
            return WindowsWireGuardNetworkSnapshot{.dnsServers = *names, .profileDnsServers = *profiles};
        }, ipv6Absent);
    } catch (...) {
        return std::nullopt;
    }
}

bool WindowsSystemIpHelperNativeApi::writeDns(
    const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkSnapshot& snapshot) noexcept
{
    MIB_IF_ROW2 row{}; row.InterfaceLuid.Value = interfaceLuid;
    const auto status = getIfEntry(&row);
    if (status != NO_ERROR) return managedAwgFailure(3406U, status);
    std::array<std::uint8_t, 16U> guid{};
    std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
    return writeDnsForPlan(interfaceLuid, snapshot, windowsIpv6FamilyAbsent(interfaceLuid, guid, *this));
}

bool WindowsSystemIpHelperNativeApi::writeDnsForPlan(const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkSnapshot& snapshot, const bool ipv6Absent) noexcept
{
    try {
        if (interfaceLuid == 0U ||
            !dnsSnapshotBounded(snapshot)) {
            return false;
        }
        NET_LUID luid{};
        luid.Value = interfaceLuid;
        GUID interfaceGuid{};
        if (diagnosticNativeResult(ConvertInterfaceLuidToGuid(
                &luid, &interfaceGuid), IpHelperDiagnosticOperation::ConvertLuidToGuid) != NO_ERROR) {
            return false;
        }
        const bool ipv4 = applyDnsFamily(
            interfaceGuid,
            snapshot,
            WireGuardAddressFamily::Ipv4);
        if (ipv6Absent) return ipv4;
        const bool ipv6 = applyDnsFamily(
            interfaceGuid,
            snapshot,
            WireGuardAddressFamily::Ipv6);
        return ipv4 && ipv6;
    } catch (...) {
        return false;
    }
}

WindowsWireGuardIpHelperApi::WindowsWireGuardIpHelperApi(
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
    std::shared_ptr<IWindowsIpHelperNativeApi> nativeApi,
    std::shared_ptr<IWindowsBypassRouteJournal> bypassJournal)
    : leakGuard_(std::move(leakGuard)),
      nativeApi_(std::move(nativeApi)), bypassJournal_(std::move(bypassJournal))
{
    if (!leakGuard_ || !nativeApi_) {
        throw std::invalid_argument(
            "Windows WireGuard network dependencies are required");
    }
}

std::optional<bool> WindowsWireGuardIpHelperApi::interfaceExists(
    const std::uint64_t interfaceLuid) noexcept
{
    if (interfaceLuid == 0U) {
        return std::nullopt;
    }
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = interfaceLuid;
    // Through the injected boundary, like every other IP Helper call. Calling
    // `GetIfEntry2` directly would answer from the real machine even under a
    // fake native API, and this answer decides whether interface-scoped undo is
    // skipped — so escaping the boundary here silently disables cleanup.
    const ULONG result = nativeApi_->getIfEntry(&row);
    if (result == NO_ERROR) {
        return true;
    }
    if (result == ERROR_FILE_NOT_FOUND || result == ERROR_NOT_FOUND) {
        return false;
    }
    return std::nullopt;
}

bool WindowsWireGuardIpHelperApi::registerAgentManagedEndpoint(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
{
    if (interfaceLuid == 0U || endpoint.port == 0U ||
        !isValidWireGuardEndpointAddress(endpoint.address)) {
        return false;
    }
    const std::scoped_lock lock(managedEndpointMutex_);
    const auto existing = managedEndpoints_.find(interfaceLuid);
    if (existing != managedEndpoints_.end()) return existing->second == endpoint;
    if (managedEndpoints_.size() >= MaximumWindowsWireGuardNetworkLegs) return false;
    managedEndpoints_.emplace(interfaceLuid, endpoint);
    return true;
}

bool WindowsWireGuardIpHelperApi::setDirectLanChoice(const std::optional<WireGuardEndpoint>& endpoint)
{
    return leakGuard_->setDirectLanChoice(endpoint);
}

bool WindowsWireGuardIpHelperApi::installLeakGuard(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint)
{
    return installLeakGuard(interfaceLuid, endpoint, false);
}

bool WindowsWireGuardIpHelperApi::installLeakGuard(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const bool endpointTcp)
{
    if (interfaceLuid == 0U) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    const auto managed = managedEndpoints_.find(interfaceLuid);
    if (managed != managedEndpoints_.end()) {
        return !endpointTcp && managed->second == endpoint &&
            leakGuard_->installAgentManagedTunnel(interfaceLuid, endpoint);
    }
    return leakGuard_->install(interfaceLuid, endpoint, endpointTcp);
}

bool WindowsWireGuardIpHelperApi::installUserspaceLeakGuard(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint, const bool endpointOnly)
{
    if (interfaceLuid == 0U) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    if (managedEndpoints_.contains(interfaceLuid)) return false;
    const auto existing = userspaceEndpoints_.find(interfaceLuid);
    if (existing != userspaceEndpoints_.end() && existing->second != endpoint) return false;
    if (existing == userspaceEndpoints_.end() && userspaceEndpoints_.size() >= MaximumWindowsWireGuardNetworkLegs)
        return false;
    const bool installed = endpointOnly
        ? leakGuard_->installAgentManagedEndpointOnly(interfaceLuid, endpoint)
        : leakGuard_->installAgentManagedTunnel(interfaceLuid, endpoint);
    if (installed) userspaceEndpoints_.insert_or_assign(interfaceLuid, endpoint);
    return installed;
}

bool WindowsWireGuardIpHelperApi::configureSessionIpv6Protection(const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkPlan& plan) noexcept
{
    try {
        if (plan.endpointOnly || plan.role != WindowsWireGuardNetworkPlanRole::Active) return true;
        // WG uses ::/0. Userspace payloads may split the default into /1s.
        // A covering route for 2000::/3 carries all public IPv6 in either form.
        const bool carriesPublicIpv6 = std::ranges::any_of(plan.baseRoutes(), [](const auto& route) {
            if (route.address.family != WireGuardAddressFamily::Ipv6 || route.prefixLength > 3U) return false;
            const auto mask = static_cast<std::uint8_t>(0xffU << (8U - route.prefixLength));
            return (route.address.bytes[0] & mask) == (0x20U & mask);
        });
        return leakGuard_->setSessionIpv6Protection(interfaceLuid,
            !carriesPublicIpv6 || ipv6Absent(interfaceLuid));
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::observeUserspaceLeakGuard(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint, const bool endpointOnly)
{
    if (interfaceLuid == 0U) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    if (managedEndpoints_.contains(interfaceLuid)) return false;
    return endpointOnly
        ? leakGuard_->observeAgentManagedEndpointOnly(interfaceLuid, endpoint)
        : leakGuard_->observeAgentManagedTunnel(interfaceLuid, endpoint);
}

std::optional<WindowsLanUnderlayRoute> WindowsSystemIpHelperNativeApi::selectLanUnderlay(
    const WireGuardEndpoint& endpoint,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) noexcept
{
    try {
        if (endpoint.address.family != WireGuardAddressFamily::Ipv4 ||
            !isValidWireGuardEndpointAddress(endpoint.address) || excludedAdapterGuids.empty()) return std::nullopt;
        PMIB_IF_TABLE2 raw = nullptr;
        if (readWindowsInterfaceTable(&raw) != NO_ERROR || !raw) return std::nullopt;
        const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
        std::optional<WindowsLanUnderlayRoute> selected;
        std::uint64_t selectedMetric = (std::numeric_limits<std::uint64_t>::max)();
        SOCKADDR_INET destination{};
        copyAddress(endpoint.address, destination);
        for (ULONG index = 0U; index < table->NumEntries; ++index) {
            auto& row = table->Table[index];
            if (!physicalLanUnderlay(row) || std::ranges::any_of(excludedAdapterGuids,
                    [&row](const auto& guid) { return std::memcmp(guid.data(), &row.InterfaceGuid, guid.size()) == 0; })) continue;
            MIB_IPFORWARD_ROW2 best{};
            SOCKADDR_INET source{};
            if (GetBestRoute2(&row.InterfaceLuid, 0U, nullptr, &destination, 0U, &best, &source) != NO_ERROR ||
                best.InterfaceLuid.Value != row.InterfaceLuid.Value || best.Loopback ||
                best.NextHop.si_family != AF_INET || source.si_family != AF_INET) continue;
            WindowsLanUnderlayRoute candidate{.interfaceLuid = row.InterfaceLuid.Value,
                .destination = endpoint.address, .source = fromIpv4(source),
                .nextHop = fromIpv4(best.NextHop), .metric = 0x5242U};
            if (!isValidWindowsLanUnderlayRoute(candidate)) continue;
            // Do not adopt a pre-existing route. This dedicated host route is
            // journaled before creation and is the only physical route removed.
            auto existing = lanUnderlayRow(candidate);
            const auto lookup = GetIpForwardEntry2(&existing);
            if (lookup != ERROR_NOT_FOUND && lookup != ERROR_FILE_NOT_FOUND) continue;
            MIB_IPINTERFACE_ROW ip{};
            InitializeIpInterfaceEntry(&ip);
            ip.Family = AF_INET;
            ip.InterfaceLuid = row.InterfaceLuid;
            if (GetIpInterfaceEntry(&ip) != NO_ERROR) continue;
            const auto metric = static_cast<std::uint64_t>(best.Metric) + ip.Metric;
            if (!selected || metric < selectedMetric ||
                (metric == selectedMetric && candidate.interfaceLuid < selected->interfaceLuid)) {
                selected = candidate;
                selectedMetric = metric;
            }
        }
        return selected;
    } catch (...) { return std::nullopt; }
}

std::optional<WindowsLanUnderlayRoute>
WindowsSystemIpHelperNativeApi::selectPhysicalEndpointUnderlay(
    const WireGuardEndpoint& endpoint,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) noexcept
{
    try {
        if (!isValidWireGuardEndpointAddress(endpoint.address) ||
            excludedAdapterGuids.empty()) return std::nullopt;
        PMIB_IF_TABLE2 raw = nullptr;
        const auto tableStatus = readWindowsInterfaceTable(&raw);
        if (tableStatus != NO_ERROR || !raw) { (void)managedAwgFailure(3440U, tableStatus); return std::nullopt; }
        // Candidate failures are provisional: a different physical interface
        // can still satisfy the full proof. Publish only if no candidate wins.
        WindowsManagedAwgDiagnosticDetail rejected{};
        const auto rejectNative = [&](const std::uint32_t step, const ULONG status) {
            if (status != NO_ERROR && rejected.step == WindowsManagedAwgDiagnosticStep::None)
                rejected = {static_cast<WindowsManagedAwgDiagnosticStep>(step), status};
        };
        const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
        std::optional<WindowsLanUnderlayRoute> selected;
        std::uint64_t selectedMetric = (std::numeric_limits<std::uint64_t>::max)();
        SOCKADDR_INET destination{};
        copyAddress(endpoint.address, destination);
        for (ULONG index = 0U; index < table->NumEntries; ++index) {
            auto& row = table->Table[index];
            if (std::ranges::any_of(excludedAdapterGuids,
                    [&row](const auto& guid) { return std::memcmp(guid.data(), &row.InterfaceGuid, guid.size()) == 0; })) continue;
            WindowsManagedAwgDiagnosticDetail classificationFailure;
            if (!physicalLanUnderlay(row, &classificationFailure)) {
                if (rejected.step == WindowsManagedAwgDiagnosticStep::None &&
                    classificationFailure.step != WindowsManagedAwgDiagnosticStep::None)
                    rejected = classificationFailure;
                continue;
            }
            MIB_IPFORWARD_ROW2 best{};
            SOCKADDR_INET source{};
            const auto bestStatus = GetBestRoute2(&row.InterfaceLuid, 0U, nullptr, &destination, 0U, &best, &source);
            if (bestStatus != NO_ERROR) { rejectNative(3441U, bestStatus); continue; }
            if (
                best.InterfaceLuid.Value != row.InterfaceLuid.Value || best.Loopback ||
                best.NextHop.si_family != nativeFamily(endpoint.address.family) ||
                source.si_family != nativeFamily(endpoint.address.family)) continue;
            WindowsLanUnderlayRoute candidate{
                .interfaceLuid = row.InterfaceLuid.Value,
                .destination = endpoint.address,
                .source = fromNativeAddress(source, endpoint.address.family),
                .nextHop = fromNativeAddress(best.NextHop, endpoint.address.family),
                .metric = 0x5242U,
            };
            if (!isValidWindowsPhysicalEndpointRoute(candidate)) continue;
            auto existing = physicalEndpointRow(candidate);
            const auto lookup = GetIpForwardEntry2(&existing);
            if (lookup == NO_ERROR) {
                if (!useExistingPhysicalEndpointRow(candidate, existing)) continue;
            } else if (lookup != ERROR_NOT_FOUND && lookup != ERROR_FILE_NOT_FOUND) { rejectNative(3442U, lookup); continue; }
            MIB_IPINTERFACE_ROW ip{};
            InitializeIpInterfaceEntry(&ip);
            ip.Family = nativeFamily(endpoint.address.family);
            ip.InterfaceLuid = row.InterfaceLuid;
            const auto ipStatus = GetIpInterfaceEntry(&ip);
            if (ipStatus != NO_ERROR) { rejectNative(3443U, ipStatus); continue; }
            const auto metric = static_cast<std::uint64_t>(best.Metric) + ip.Metric;
            if (!selected || metric < selectedMetric ||
                (metric == selectedMetric && candidate.interfaceLuid < selected->interfaceLuid)) {
                selected = candidate;
                selectedMetric = metric;
            }
        }
        if (!selected && rejected.step != WindowsManagedAwgDiagnosticStep::None)
            (void)windowsManagedAwgDiagnosticFailure(rejected.step, rejected.status);
        return selected;
    } catch (...) { return std::nullopt; }
}

std::optional<WindowsLanUnderlayRoute> WindowsSystemIpHelperNativeApi::selectBypassUnderlay() noexcept
{
    try {
        PMIB_IF_TABLE2 raw = nullptr;
        if (readWindowsInterfaceTable(&raw) != NO_ERROR || !raw) return std::nullopt;
        const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
        // Any public address: only the per-interface default route matters.
        SOCKADDR_INET destination{};
        destination.si_family = AF_INET;
        destination.Ipv4.sin_family = AF_INET;
        destination.Ipv4.sin_addr.S_un.S_addr = htonl(0x01010101U);
        std::optional<WindowsLanUnderlayRoute> selected;
        std::uint64_t selectedMetric = (std::numeric_limits<std::uint64_t>::max)();
        for (ULONG index = 0U; index < table->NumEntries; ++index) {
            auto& row = table->Table[index];
            if (!physicalLanUnderlay(row)) continue;
            MIB_IPFORWARD_ROW2 best{};
            SOCKADDR_INET source{};
            if (GetBestRoute2(&row.InterfaceLuid, 0U, nullptr, &destination, 0U, &best, &source) != NO_ERROR ||
                best.InterfaceLuid.Value != row.InterfaceLuid.Value || best.Loopback ||
                best.NextHop.si_family != AF_INET ||
                (best.NextHop.Ipv4.sin_addr.S_un.S_addr == 0U && row.Type != IF_TYPE_PPP) ||
                source.si_family != AF_INET) continue;
            MIB_IPINTERFACE_ROW ip{};
            InitializeIpInterfaceEntry(&ip);
            ip.Family = AF_INET;
            ip.InterfaceLuid = row.InterfaceLuid;
            if (GetIpInterfaceEntry(&ip) != NO_ERROR) continue;
            const auto metric = static_cast<std::uint64_t>(best.Metric) + ip.Metric;
            if (!selected || metric < selectedMetric ||
                (metric == selectedMetric && row.InterfaceLuid.Value < selected->interfaceLuid)) {
                selected = WindowsLanUnderlayRoute{.interfaceLuid = row.InterfaceLuid.Value,
                    .source = fromIpv4(source), .nextHop = fromIpv4(best.NextHop),
                    .metric = WindowsBypassRouteMetric};
                selectedMetric = metric;
            }
        }
        return selected;
    } catch (...) { return std::nullopt; }
}

std::uint64_t windowsDefaultRouteIdentity() noexcept
{
    PMIB_IPFORWARD_TABLE2 raw = nullptr;
    const auto read = GetIpForwardTable2(AF_UNSPEC, &raw);
    if (read == ERROR_NOT_FOUND) return 0U;
    if (read != NO_ERROR || !raw) return 1U;
    const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
    bool found = false;
    std::uint64_t identity = 0U;
    for (ULONG index = 0U; index < table->NumEntries; ++index) {
        const auto& row = table->Table[index];
        if (row.DestinationPrefix.PrefixLength != 0U || row.Loopback) continue;
        MIB_IPINTERFACE_ROW ip{};
        InitializeIpInterfaceEntry(&ip);
        ip.Family = row.DestinationPrefix.Prefix.si_family;
        ip.InterfaceLuid = row.InterfaceLuid;
        // A static gateway stays listed on an unplugged adapter.
        if (GetIpInterfaceEntry(&ip) != NO_ERROR || !ip.Connected) continue;
        found = true;
        std::uint64_t hash = 1469598103934665603U;
        const auto mix = [&hash](const auto& value) {
            for (const auto byte : std::as_bytes(std::span{&value, 1U}))
                hash = (hash ^ std::to_integer<std::uint64_t>(byte)) * 1099511628211U;
        };
        mix(row.InterfaceLuid.Value);
        if (ip.Family == AF_INET) mix(row.NextHop.Ipv4.sin_addr);
        else mix(row.NextHop.Ipv6.sin6_addr);
        identity += hash; // The table has no stable order.
    }
    return found ? std::max<std::uint64_t>(identity, 1U) : 0U;
}

void WindowsSystemIpHelperNativeApi::sweepRoutesWithMetric(const std::uint32_t metric) noexcept
{
    // A public metric is not an ownership record. Exact journaled route undo
    // is the only permitted deletion; legacy unjournaled rows stay untouched.
    (void)metric;
}

bool windowsLanRoutesConflictFreeAgainstAddresses(const std::uint64_t interfaceLuid,
    const std::span<const WireGuardIpPrefix> routes,
    const std::span<const MIB_UNICASTIPADDRESS_ROW> addresses) noexcept
{
    if (interfaceLuid == 0U || !isValidOpenVpnLanRoutes(routes)) return false;
    const auto number = [](const WireGuardIpAddress& value) noexcept {
        return (static_cast<std::uint32_t>(value.bytes[0]) << 24U) |
            (static_cast<std::uint32_t>(value.bytes[1]) << 16U) |
            (static_cast<std::uint32_t>(value.bytes[2]) << 8U) | value.bytes[3];
    };
    for (const auto& row : addresses) {
        if (row.InterfaceLuid.Value == 0U || row.Address.si_family != AF_INET ||
            row.OnLinkPrefixLength > 32U) return false;
        if (row.InterfaceLuid.Value == interfaceLuid) continue;
        const auto existing = number(fromIpv4(row.Address));
        for (const auto& route : routes) {
            if (route.address.family != WireGuardAddressFamily::Ipv4 || route.prefixLength == 0U ||
                route.prefixLength > 32U) return false;
            const auto sharedBits = (std::min)(row.OnLinkPrefixLength, route.prefixLength);
            const auto mask = sharedBits == 0U ? 0U : 0xffffffffU << (32U - sharedBits);
            if ((existing & mask) == (number(route.address) & mask)) return false;
        }
    }
    return true;
}

bool WindowsSystemIpHelperNativeApi::lanRoutesConflictFree(const std::uint64_t interfaceLuid,
    const std::vector<WireGuardIpPrefix>& routes) noexcept
{
    PMIB_UNICASTIPADDRESS_TABLE raw = nullptr;
    if (GetUnicastIpAddressTable(AF_INET, &raw) != NO_ERROR || !raw) return false;
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
    return windowsLanRoutesConflictFreeAgainstAddresses(interfaceLuid, routes,
        std::span<const MIB_UNICASTIPADDRESS_ROW>{table->Table, table->NumEntries});
}

bool WindowsWireGuardIpHelperApi::lanRoutesConflictFree(const std::uint64_t interfaceLuid,
    const std::vector<WireGuardIpPrefix>& routes)
{
    return nativeApi_->lanRoutesConflictFree(interfaceLuid, routes);
}

bool WindowsSystemIpHelperNativeApi::observeLanUnderlay(const WindowsLanUnderlayRoute& route) noexcept
{
    if (!isValidWindowsLanUnderlayRoute(route)) return false;
    MIB_IF_ROW2 interfaceRow{};
    interfaceRow.InterfaceLuid.Value = route.interfaceLuid;
    if (readWindowsInterfaceRow(&interfaceRow) != NO_ERROR || !physicalLanUnderlay(interfaceRow)) return false;
    SOCKADDR_INET destination{}, source{};
    copyAddress(route.destination, destination);
    MIB_IPFORWARD_ROW2 best{};
    return GetBestRoute2(nullptr, 0U, nullptr, &destination, 0U, &best, &source) == NO_ERROR &&
        best.InterfaceLuid.Value == route.interfaceLuid && best.DestinationPrefix.PrefixLength == 32U &&
        addressMatches(best.DestinationPrefix.Prefix, route.destination) &&
        addressMatches(best.NextHop, route.nextHop) && addressMatches(source, route.source) &&
        best.Metric == route.metric && best.Protocol == MIB_IPPROTO_NETMGMT;
}

bool WindowsSystemIpHelperNativeApi::observePhysicalEndpointUnderlay(
    const WindowsLanUnderlayRoute& route) noexcept
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return false;
    MIB_IF_ROW2 interfaceRow{};
    interfaceRow.InterfaceLuid.Value = route.interfaceLuid;
    const auto interfaceStatus = readWindowsInterfaceRow(&interfaceRow);
    if (interfaceStatus != NO_ERROR) return managedAwgFailure(3430U, interfaceStatus);
    WindowsManagedAwgDiagnosticDetail classificationFailure;
    if (!physicalLanUnderlay(interfaceRow, &classificationFailure)) {
        if (classificationFailure.step != WindowsManagedAwgDiagnosticStep::None)
            (void)windowsManagedAwgDiagnosticFailure(classificationFailure.step, classificationFailure.status);
        return managedAwgFailure(3430U);
    }
    SOCKADDR_INET destination{}, source{};
    copyAddress(route.destination, destination);
    MIB_IPFORWARD_ROW2 best{};
    const auto routeStatus = GetBestRoute2(nullptr, 0U, nullptr, &destination, 0U, &best, &source);
    return (routeStatus == NO_ERROR &&
        best.InterfaceLuid.Value == route.interfaceLuid &&
        best.DestinationPrefix.PrefixLength == physicalEndpointPrefixLength(route) &&
        addressMatches(best.DestinationPrefix.Prefix, route.destination) &&
        addressMatches(best.NextHop, route.nextHop) &&
        addressMatches(source, route.source) &&
        best.Metric == route.metric && best.Protocol == MIB_IPPROTO_NETMGMT) || managedAwgFailure(3431U, routeStatus);
}

bool WindowsWireGuardIpHelperApi::installLanLeakGuard(const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkPlan& plan)
{
    const std::scoped_lock lock(managedEndpointMutex_);
    if (managedEndpoints_.contains(interfaceLuid)) return false;
    return plan.lanOnly && plan.dnsServers.empty() && leakGuard_->installLan(
        interfaceLuid, plan.endpoint, plan.routes, plan.endpointTcp, plan.endpointOnly, plan.viaPrimary);
}

bool WindowsWireGuardIpHelperApi::installEndpointOnlyLeakGuard(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint,
    const bool endpointTcp)
{
    if (interfaceLuid == 0U) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    const auto managed = managedEndpoints_.find(interfaceLuid);
    if (managed != managedEndpoints_.end()) {
        return !endpointTcp && managed->second == endpoint &&
            leakGuard_->installAgentManagedEndpointOnly(interfaceLuid, endpoint);
    }
    bool userspaceLease = false;
    for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            userspaceLease = userspaceLease ||
                interfaceLuid == windowsUserspaceSlotIdentity(engine, slot).endpointLeaseKey;
        }
    }
    // HY2's UDP lifetime permit deliberately uses the ordinary endpoint-only
    // backend. Record the same fixed-key lease authority as the application-
    // bound userspace backend, without changing which native permit is used.
    if (userspaceLease) {
        const auto existing = userspaceEndpoints_.find(interfaceLuid);
        if ((existing != userspaceEndpoints_.end() && existing->second != endpoint) ||
            (existing == userspaceEndpoints_.end() && userspaceEndpoints_.size() >= MaximumWindowsWireGuardNetworkLegs))
            return false;
    }
    const bool installed = leakGuard_->installEndpointOnly(interfaceLuid, endpoint, endpointTcp);
    if (installed && userspaceLease) userspaceEndpoints_.insert_or_assign(interfaceLuid, endpoint);
    return installed;
}

bool WindowsWireGuardIpHelperApi::observeEndpointOnlyLeakGuard(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint,
    const bool endpointTcp)
{
    if (interfaceLuid == 0U) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    const auto managed = managedEndpoints_.find(interfaceLuid);
    if (managed != managedEndpoints_.end()) {
        return !endpointTcp && managed->second == endpoint &&
            leakGuard_->observeAgentManagedEndpointOnly(interfaceLuid, endpoint);
    }
    return leakGuard_->observeEndpointOnly(interfaceLuid, endpoint, endpointTcp);
}

bool WindowsWireGuardIpHelperApi::installStandbyTransportGuard(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const std::uint64_t underlayLuid)
{
    const std::scoped_lock lock(managedEndpointMutex_);
    const auto managed = managedEndpoints_.find(interfaceLuid);
    if (managed != managedEndpoints_.end())
        return managed->second == endpoint && leakGuard_->installAgentManagedEndpointOnly(interfaceLuid, endpoint);
    return leakGuard_->installWireGuardStandbyTransport(interfaceLuid, endpoint, underlayLuid);
}

bool WindowsWireGuardIpHelperApi::installStandbyProbeGuard(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const std::uint64_t underlayLuid,
    const std::span<const WireGuardIpAddress> dnsServers)
{
    return installStandbyTransportGuard(interfaceLuid, endpoint, underlayLuid) &&
        leakGuard_->installStandbyProbeGuard(interfaceLuid, dnsServers);
}

bool WindowsWireGuardIpHelperApi::removeStandbyProbeGuard(const std::uint64_t interfaceLuid) noexcept
{
    return leakGuard_->removeStandbyProbeGuard(interfaceLuid);
}

std::optional<WindowsLanUnderlayRoute> WindowsWireGuardIpHelperApi::selectLanUnderlay(
    const WireGuardEndpoint& endpoint,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    return nativeApi_->selectLanUnderlay(endpoint, excludedAdapterGuids);
}

std::optional<WindowsLanUnderlayRoute> WindowsWireGuardIpHelperApi::selectPhysicalEndpointUnderlay(
    const WireGuardEndpoint& endpoint,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    auto candidate = nativeApi_->selectPhysicalEndpointUnderlay(endpoint, excludedAdapterGuids);
    if (!candidate) return std::nullopt;
    auto row = physicalEndpointRow(*candidate);
    const auto lookup = nativeApi_->getRoute(&row);
    if (missingObject(lookup)) return candidate;
    if (lookup != NO_ERROR || !useExistingPhysicalEndpointRow(*candidate, row)) return std::nullopt;
    return candidate;
}

WindowsLanUnderlayCreateResult WindowsWireGuardIpHelperApi::addLanUnderlayRoute(const WindowsLanUnderlayRoute& route)
{
    if (!isValidWindowsLanUnderlayRoute(route)) return WindowsLanUnderlayCreateResult::Failure;
    const auto row = lanUnderlayRow(route);
    const auto result = nativeApi_->createRoute(&row);
    return result == NO_ERROR ? WindowsLanUnderlayCreateResult::Created :
        result == ERROR_OBJECT_ALREADY_EXISTS || result == ERROR_ALREADY_EXISTS
            ? WindowsLanUnderlayCreateResult::AlreadyExists : WindowsLanUnderlayCreateResult::Failure;
}

bool WindowsWireGuardIpHelperApi::removeLanUnderlayRoute(const WindowsLanUnderlayRoute& route) noexcept
{
    if (!isValidWindowsLanUnderlayRoute(route)) return false;
    auto row = lanUnderlayRow(route);
    const auto read = nativeApi_->getRoute(&row);
    if (read == ERROR_NOT_FOUND || read == ERROR_FILE_NOT_FOUND) return true;
    if (read != NO_ERROR || row.InterfaceLuid.Value != route.interfaceLuid ||
        row.DestinationPrefix.PrefixLength != 32U || !addressMatches(row.DestinationPrefix.Prefix, route.destination) ||
        !addressMatches(row.NextHop, route.nextHop) || row.Metric != route.metric ||
        row.Protocol != MIB_IPPROTO_NETMGMT) return false;
    return deletionSucceeded(deleteRouteWithDiagnostics(*nativeApi_, row, 1U));
}

std::optional<WindowsLanUnderlayRoute> WindowsWireGuardIpHelperApi::selectBypassUnderlay()
{
    return nativeApi_->selectBypassUnderlay();
}

WindowsLanUnderlayCreateResult WindowsWireGuardIpHelperApi::addBypassRoute(const WindowsBypassRoute& route)
{
    const std::scoped_lock lock(bypassMutex_);
    if (!validBypassRoute(route) || !bypassJournal_ || !bypassRecoveryReady_) return WindowsLanUnderlayCreateResult::Failure;
    auto before = bypassJournal_->load();
    if (!before || before->size() >= MaximumWindowsLegacyBypassRoutes) return WindowsLanUnderlayCreateResult::Failure;
    MIB_IF_ROW2 identity{}; identity.InterfaceLuid.Value = route.interfaceLuid;
    if (nativeApi_->getIfEntry(&identity) != NO_ERROR || identity.InterfaceLuid.Value != route.interfaceLuid)
        return WindowsLanUnderlayCreateResult::Failure;
    // On-link 0.0.0.0 is the expected PPP gateway, not a missing gateway.
    // Other underlays still need the explicit next hop selected above.
    if (std::ranges::all_of(route.nextHop.bytes, [](const auto byte) { return byte == 0U; }) &&
        identity.Type != IF_TYPE_PPP) return WindowsLanUnderlayCreateResult::Failure;
    WindowsRouteInterfaceGuid guid{};
    std::memcpy(guid.data(), &identity.InterfaceGuid, guid.size());
    if (std::ranges::all_of(guid, [](auto value) { return value == 0U; }))
        return WindowsLanUnderlayCreateResult::Failure;
    if (std::ranges::any_of(*before, [&](const auto& receipt) { return receipt.route == route; }))
        return WindowsLanUnderlayCreateResult::AlreadyExists;
    return createReceiptedBypassRoutes(std::span{&route, 1U}, guid, *before, false);
}

WindowsLanUnderlayCreateResult WindowsWireGuardIpHelperApi::createReceiptedBypassRoutes(
    const std::span<const WindowsBypassRoute> routes, const WindowsRouteInterfaceGuid& guid,
    std::vector<WindowsBypassRouteReceipt>& before, const bool requireActiveInterface)
{
    using Result = WindowsLanUnderlayCreateResult;
    auto pending = before;
    pending.reserve(before.size() + routes.size());
    for (const auto& route : routes) {
        auto row = bypassRow(route);
        const auto read = nativeApi_->getRoute(&row);
        if (read == NO_ERROR) return Result::AlreadyExists;
        if (!missingObject(read)) return Result::Failure;
        pending.push_back({route, guid});
    }
    before.reserve(pending.size());
    // Reserve ownership before any native mutation. Startup already retires
    // an intent whose exact row is absent, including a crash before Create.
    if (!bypassJournal_->replace(before, pending)) return Result::Failure;
    const auto interfaceMatches = [&] {
        MIB_IF_ROW2 identity{};
        identity.InterfaceLuid.Value = routes.front().interfaceLuid;
        return nativeApi_->getIfEntry(&identity) == NO_ERROR &&
            identity.InterfaceLuid.Value == routes.front().interfaceLuid &&
            (!requireActiveInterface || identity.OperStatus == IfOperStatusUp) &&
            std::memcmp(&identity.InterfaceGuid, guid.data(), guid.size()) == 0;
    };
    if (!interfaceMatches()) {
        (void)bypassJournal_->replace(pending, before);
        return Result::Failure;
    }
    const auto first = before.size();
    std::size_t created = 0U;
    ULONG result = NO_ERROR;
    for (const auto& route : routes) {
        auto row = bypassRow(route);
        row.Immortal = FALSE;
        row.ValidLifetime = row.PreferredLifetime = BypassUnpublishedLifetimeSeconds;
        result = nativeApi_->createRoute(&row);
        if (result != NO_ERROR) break;
        ++created;
    }
    if (result == NO_ERROR && interfaceMatches()) {
        const bool finalized = std::ranges::all_of(routes, [&](const auto& route) {
            auto row = bypassRow(route);
            if (nativeApi_->getRoute(&row) != NO_ERROR || !bypassRowMatches(row, route) ||
                !row.ValidLifetime || !receiptedRouteLifetime(row)) return false;
            row.Immortal = TRUE;
            row.ValidLifetime = row.PreferredLifetime = 0xffffffffU;
            return nativeApi_->setRoute(&row) == NO_ERROR;
        });
        if (finalized) {
            before.swap(pending);
            return Result::Created;
        }
    }
    // A concurrent AlreadyExists result does not confer ownership. Roll back
    // only successful creates and keep their receipts if deletion fails.
    for (std::size_t i = 0; i < created; ++i) {
        const auto& receipt = pending[first + i];
        if (!removeOwnedBypassRoute(receipt)) before.push_back(receipt);
    }
    (void)bypassJournal_->replace(pending, before);
    return result == ERROR_OBJECT_ALREADY_EXISTS || result == ERROR_ALREADY_EXISTS
        ? Result::AlreadyExists : Result::Failure;
}

bool WindowsWireGuardIpHelperApi::observeBypassRoute(const WindowsBypassRoute& route)
{
    const std::scoped_lock lock(bypassMutex_);
    if (!validBypassRoute(route) || !bypassJournal_ || !bypassRecoveryReady_) return false;
    const auto receipts = bypassJournal_->load();
    if (!receipts) return false;
    const auto receipt = std::ranges::find_if(*receipts, [&](const auto& item) { return item.route == route; });
    if (receipt == receipts->end()) return false;
    MIB_IF_ROW2 identity{}; identity.InterfaceLuid.Value = route.interfaceLuid;
    if (nativeApi_->getIfEntry(&identity) != NO_ERROR || identity.InterfaceLuid.Value != route.interfaceLuid ||
        identity.OperStatus != IfOperStatusUp ||
        std::memcmp(&identity.InterfaceGuid, receipt->interfaceGuid.data(), receipt->interfaceGuid.size()) != 0) return false;
    auto row = bypassRow(route);
    return nativeApi_->getRoute(&row) == NO_ERROR && row.InterfaceLuid.Value == route.interfaceLuid &&
        row.DestinationPrefix.PrefixLength == route.prefix.prefixLength &&
        addressMatches(row.DestinationPrefix.Prefix, route.prefix.address) && addressMatches(row.NextHop, route.nextHop) &&
        row.Metric == route.metric && row.Protocol == MIB_IPPROTO_NETMGMT && permanentRoute(row);
}

bool WindowsWireGuardIpHelperApi::removeBypassRoute(const WindowsBypassRoute& route) noexcept
{
    try {
        const std::scoped_lock lock(bypassMutex_);
        if (!validBypassRoute(route) || !bypassJournal_) return false;
        const auto before = bypassJournal_->load();
        if (!before) return false;
        const auto receipt = std::ranges::find_if(*before, [&](const auto& value) { return value.route == route; });
        if (receipt == before->end()) return false;
        auto after = *before;
        after.erase(after.begin() + std::distance(before->begin(), receipt));
        return removeOwnedBypassRoute(*receipt) && bypassJournal_->replace(*before, after);
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::addRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& routes)
{
    try {
        const std::scoped_lock lock(bypassMutex_);
        if (routes.empty()) return true;
        if (routes.size() > MaximumWindowsBypassRoutes || !bypassJournal_ || !bypassRecoveryReady_) return false;
        auto current = bypassJournal_->load();
        if (!current || current->size() > MaximumWindowsBypassRoutes - routes.size()) return false;

        const auto& selected = routes.front();
        const auto identity = activeBypassInterface(*nativeApi_, selected.interfaceLuid);
        if (!identity || (std::ranges::all_of(selected.nextHop.bytes, [](auto byte) { return byte == 0U; })
                ? identity->Type != IF_TYPE_PPP : !isValidWireGuardEndpointAddress(selected.nextHop))) return false;
        WindowsRouteInterfaceGuid guid{};
        std::memcpy(guid.data(), &identity->InterfaceGuid, guid.size());
        std::set<WindowsBypassRoute, BypassRouteLess> unique;
        for (const auto& receipt : *current) unique.insert(receipt.route);
        for (const auto& route : routes) {
            if (!validRoutingRulesBypassRoute(route) || route.interfaceLuid != selected.interfaceLuid ||
                route.nextHop != selected.nextHop || !unique.insert(route).second) return false;
        }

        std::size_t created = 0U;
        try {
            while (created < routes.size()) {
                const auto count = std::min(RoutingRulesBypassChunkSize, routes.size() - created);
                if (createReceiptedBypassRoutes(std::span{routes}.subspan(created, count), guid, *current, true) !=
                    WindowsLanUnderlayCreateResult::Created) break;
                created += count;
            }
            if (created == routes.size()) return true;
        } catch (...) {
            // A journal error can retain intents, with any surviving rows
            // still covered by the durable write-ahead receipts.
        }
        if (created != 0U) (void)retireBypassRoutesLocked(std::span{routes}.first(created));
        return false;
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::observeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& routes)
{
    try {
        const std::scoped_lock lock(bypassMutex_);
        if (routes.empty()) return true;
        if (routes.size() > MaximumWindowsBypassRoutes || !bypassJournal_ || !bypassRecoveryReady_) return false;
        const auto receipts = bypassJournal_->load();
        if (!receipts) return false;
        std::map<WindowsBypassRoute, WindowsRouteInterfaceGuid, BypassRouteLess> owned;
        for (const auto& receipt : *receipts) owned.emplace(receipt.route, receipt.interfaceGuid);
        std::map<std::uint64_t, MIB_IF_ROW2> interfaces;
        for (const auto& route : routes) {
            if (!validRoutingRulesBypassRoute(route)) return false;
            const auto receipt = owned.find(route);
            if (receipt == owned.end()) return false;
            auto identity = interfaces.find(route.interfaceLuid);
            if (identity == interfaces.end()) {
                const auto observed = activeBypassInterface(*nativeApi_, route.interfaceLuid);
                if (!observed) return false;
                identity = interfaces.emplace(route.interfaceLuid, *observed).first;
            }
            if (std::memcmp(&identity->second.InterfaceGuid, receipt->second.data(), receipt->second.size()) != 0) return false;
        }
        // Use the existing exact route table snapshot for large batches. A
        // readback per prefix otherwise makes thousands of native IPC calls
        // before and again after the WFP transaction.
        if (routes.size() >= RoutingRulesBypassChunkSize) {
            const auto snapshot = nativeApi_->routeSnapshot();
            if (!snapshot) return false;
            std::set<WindowsBypassRoute, BypassRouteLess> observed;
            for (const auto& row : *snapshot) {
                if (row.Metric != WindowsBypassRouteMetric || row.Protocol != MIB_IPPROTO_NETMGMT ||
                    !permanentRoute(row) || !interfaces.contains(row.InterfaceLuid.Value) ||
                    row.DestinationPrefix.Prefix.si_family != AF_INET || row.NextHop.si_family != AF_INET) continue;
                const auto prefix = nativePrefix(row.DestinationPrefix);
                if (prefix) observed.insert({.interfaceLuid = row.InterfaceLuid.Value, .prefix = *prefix,
                    .nextHop = fromNativeAddress(row.NextHop, WireGuardAddressFamily::Ipv4)});
            }
            if (!std::ranges::all_of(routes, [&](const auto& route) { return observed.contains(route); }))
                return false;
        } else {
            for (const auto& route : routes) {
                auto row = bypassRow(route);
                if (nativeApi_->getRoute(&row) != NO_ERROR || !bypassRowMatches(row, route) || !permanentRoute(row))
                    return false;
            }
        }
        for (const auto& [luid, before] : interfaces) {
            const auto after = activeBypassInterface(*nativeApi_, luid);
            if (!after || std::memcmp(&before.InterfaceGuid, &after->InterfaceGuid, sizeof(GUID)) != 0) return false;
        }
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::removeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& routes)
{
    try {
        const std::scoped_lock lock(bypassMutex_);
        return routes.empty() || retireBypassRoutesLocked(routes);
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::retireBypassRoutesLocked(const std::span<const WindowsBypassRoute> routes, const bool all)
{
    if (routes.size() > MaximumWindowsBypassRoutes || !bypassJournal_) return false;
    std::set<WindowsBypassRoute, BypassRouteLess> target;
    for (const auto& route : routes) {
        if (!validRoutingRulesBypassRoute(route)) return false;
        target.insert(route);
    }
    const auto before = bypassJournal_->load();
    if (!before) return false;
    std::vector<WindowsBypassRouteReceipt> remaining;
    remaining.reserve(before->size());
    bool clean = true;
    for (const auto& receipt : *before) {
        const bool selected = all || target.contains(receipt.route);
        if (selected && removeOwnedBypassRoute(receipt)) continue;
        if (selected) clean = false;
        remaining.push_back(receipt);
    }
    // Missing rows are an idempotent removal on restart. Preserve all
    // failed receipts, and publish completed removals in a single write.
    if (remaining.size() != before->size() && !bypassJournal_->replace(*before, remaining)) return false;
    return clean;
}

bool WindowsWireGuardIpHelperApi::removeOwnedBypassRoute(const WindowsBypassRouteReceipt& receipt) noexcept
{
    const auto& route = receipt.route;
    MIB_IF_ROW2 identity{}; identity.InterfaceLuid.Value = route.interfaceLuid;
    const auto identityResult = nativeApi_->getIfEntry(&identity);
    if (identityResult == ERROR_NOT_FOUND || identityResult == ERROR_FILE_NOT_FOUND) return true;
    if (identityResult != NO_ERROR || identity.InterfaceLuid.Value != route.interfaceLuid) return false;
    // LUIDs can be recycled after boot. A different GUID retires the receipt,
    // without touching any route on that replacement/foreign interface.
    const bool sameInterface = std::memcmp(&identity.InterfaceGuid, receipt.interfaceGuid.data(), receipt.interfaceGuid.size()) == 0;
    auto row = bypassRow(route);
    const auto read = nativeApi_->getRoute(&row);
    if (read == ERROR_NOT_FOUND || read == ERROR_FILE_NOT_FOUND) return true;
    // A provisional row under a changed identity might be an interrupted
    // Create. Wait for its bounded lifetime without deleting a foreign row.
    if (!sameInterface) return read == NO_ERROR && (!bypassRowMatches(row, route) || permanentRoute(row) ||
        !row.ValidLifetime || !receiptedRouteLifetime(row));
    // A mismatch may be a finalized route changed in place. Keep its receipt
    // pending and require an ownership match before deleting a row.
    if (read != NO_ERROR || !bypassRowMatches(row, route) || !receiptedRouteLifetime(row)) return false;
    return deletionSucceeded(deleteRouteWithDiagnostics(*nativeApi_, row, 2U));
}

bool WindowsWireGuardIpHelperApi::recoverJournaledBypassRoutes() noexcept
{
    try {
        const std::scoped_lock lock(bypassMutex_);
        if (startupBypassRouteRecoveryComplete()) return true;
        if (!retireBypassRoutesLocked({}, true)) return false;
        bypassRecoveryReady_.store(true, std::memory_order_release);
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::startupBypassRouteRecoveryComplete() const noexcept
{
    return !bypassJournal_ || bypassRecoveryReady_.load(std::memory_order_acquire);
}

bool WindowsWireGuardIpHelperApi::setBypassPermits(const std::uint64_t interfaceLuid,
    const std::vector<WireGuardIpPrefix>& prefixes)
{
    if (!interfaceLuid || prefixes.size() > MaximumSplitTunnelPrefixes) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    if (!bypassPrefixes_.contains(interfaceLuid) && !prefixes.empty() &&
        bypassPrefixes_.size() >= MaximumWindowsWireGuardNetworkLegs) return false;
    if (!leakGuard_->setBypass(interfaceLuid, prefixes)) return false;
    if (prefixes.empty()) bypassPrefixes_.erase(interfaceLuid);
    else bypassPrefixes_.insert_or_assign(interfaceLuid, prefixes);
    return true;
}

bool WindowsWireGuardIpHelperApi::setRoutingRules(const std::uint64_t interfaceLuid,
    const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
    const std::vector<WindowsRoutingRuleBlock>& block, const std::uint64_t underlayLuid, const bool active,
    const bool lanAccess)
{
    if (!interfaceLuid || direct.size() > MaximumWindowsBypassRoutes) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    if (!bypassPrefixes_.contains(interfaceLuid) && !direct.empty() &&
        bypassPrefixes_.size() >= MaximumWindowsWireGuardNetworkLegs) return false;
    if (direct.empty()) {
        if (!leakGuard_->setRoutingRules(interfaceLuid, direct, proxy, block, underlayLuid, active, lanAccess)) return false;
        bypassPrefixes_.erase(interfaceLuid);
        return true;
    }
    auto observedDirect = direct;
    const auto [entry, inserted] = bypassPrefixes_.try_emplace(interfaceLuid);
    if (!leakGuard_->setRoutingRules(interfaceLuid, direct, proxy, block, underlayLuid, active, lanAccess)) {
        if (inserted) bypassPrefixes_.erase(entry);
        return false;
    }
    entry->second.swap(observedDirect);
    return true;
}

bool WindowsWireGuardIpHelperApi::routingRulesPublicationStopped() const noexcept
{
    return leakGuard_->routingRulesPublicationStopped();
}

bool WindowsWireGuardIpHelperApi::updateRoutingRules(const std::uint64_t luid,
    const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
    const std::vector<WindowsRoutingRuleBlock>& block, const std::uint64_t underlay, const bool lan)
{
    if (!luid || direct.size() > MaximumWindowsBypassRoutes) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    if (!bypassPrefixes_.contains(luid) && !direct.empty() &&
        bypassPrefixes_.size() >= MaximumWindowsWireGuardNetworkLegs) return false;
    auto next = direct;
    const auto [entry, inserted] = bypassPrefixes_.try_emplace(luid);
    if (!leakGuard_->updateRoutingRules(luid, direct, proxy, block, underlay, lan)) {
        if (inserted) bypassPrefixes_.erase(entry);
        return false;
    }
    if (next.empty()) bypassPrefixes_.erase(entry);
    else entry->second.swap(next);
    return true;
}

bool WindowsWireGuardIpHelperApi::retireRoutingRulesForStop(const std::uint64_t interfaceLuid) noexcept
{
    return leakGuard_->retireRoutingRulesForStop(interfaceLuid);
}

bool WindowsWireGuardIpHelperApi::setInversePolicy(const bool enabled,
    const std::vector<WireGuardIpPrefix>& prefixes)
{
    return leakGuard_->setInversePolicy(enabled, prefixes);
}

void WindowsWireGuardIpHelperApi::sweepBypassRoutes() noexcept
{
    // Legacy callers have no exact durable ownership records to pass here.
    // Never delegate a machine-wide deletion based solely on a public metric.
}

bool WindowsWireGuardIpHelperApi::observeLanUnderlayRoute(const WindowsLanUnderlayRoute& route)
{
    if (!isValidWindowsLanUnderlayRoute(route)) return false;
    auto row = lanUnderlayRow(route);
    return nativeApi_->getRoute(&row) == NO_ERROR && row.InterfaceLuid.Value == route.interfaceLuid &&
        row.DestinationPrefix.PrefixLength == 32U && addressMatches(row.DestinationPrefix.Prefix, route.destination) &&
        addressMatches(row.NextHop, route.nextHop) && row.Metric == route.metric &&
        row.Protocol == MIB_IPPROTO_NETMGMT && nativeApi_->observeLanUnderlay(route);
}

WindowsLanUnderlayCreateResult WindowsWireGuardIpHelperApi::addPhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route)
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return WindowsLanUnderlayCreateResult::Failure;
    const auto row = physicalEndpointRow(route);
    const auto result = nativeApi_->createRoute(&row);
    return result == NO_ERROR ? WindowsLanUnderlayCreateResult::Created :
        result == ERROR_OBJECT_ALREADY_EXISTS || result == ERROR_ALREADY_EXISTS
            ? WindowsLanUnderlayCreateResult::AlreadyExists : WindowsLanUnderlayCreateResult::Failure;
}

bool WindowsWireGuardIpHelperApi::removePhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route) noexcept
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return false;
    auto row = physicalEndpointRow(route);
    const auto read = nativeApi_->getRoute(&row);
    if (read == ERROR_NOT_FOUND || read == ERROR_FILE_NOT_FOUND) return true;
    if (read != NO_ERROR || row.InterfaceLuid.Value != route.interfaceLuid ||
        row.DestinationPrefix.PrefixLength != physicalEndpointPrefixLength(route) ||
        !addressMatches(row.DestinationPrefix.Prefix, route.destination) ||
        !addressMatches(row.NextHop, route.nextHop) || row.Metric != route.metric ||
        row.Protocol != MIB_IPPROTO_NETMGMT) return false;
    return deletionSucceeded(deleteRouteWithDiagnostics(*nativeApi_, row, 3U));
}

bool WindowsWireGuardIpHelperApi::observePhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route)
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return false;
    auto row = physicalEndpointRow(route);
    auto actual = route;
    const auto status = nativeApi_->getRoute(&row);
    return (status == NO_ERROR && useExistingPhysicalEndpointRow(actual, row) &&
        nativeApi_->observePhysicalEndpointUnderlay(actual)) || managedAwgFailure(3244U, status);
}

bool WindowsWireGuardIpHelperApi::removeLeakGuard(
    const std::uint64_t interfaceLuid) noexcept
{
    // A refresh, failed connect or expired profile can temporarily leave no
    // tunnel. Their cleanup must retain the persistent IPv4/IPv6 block.
    try {
        if (interfaceLuid == 0U) return false;
        const std::scoped_lock lock(managedEndpointMutex_);
        if (!leakGuard_->remove(interfaceLuid) || !removeStandbyProbeGuard(interfaceLuid)) return false;
        managedEndpoints_.erase(interfaceLuid);
        userspaceEndpoints_.erase(interfaceLuid);
        bypassPrefixes_.erase(interfaceLuid);
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardIpHelperApi::releaseGlobalGuard() noexcept
{
    return leakGuard_->tunnelCount() == 0U &&
        leakGuard_->disableGlobalGuard();
}

std::optional<WindowsWireGuardNetworkSnapshot>
WindowsWireGuardIpHelperApi::capture(
    const std::uint64_t interfaceLuid)
{
    if (interfaceLuid == 0U) {
        return std::nullopt;
    }
    MIB_IPINTERFACE_ROW ipv4{};
    InitializeIpInterfaceEntry(&ipv4);
    ipv4.Family = AF_INET;
    ipv4.InterfaceLuid.Value = interfaceLuid;
    MIB_IPINTERFACE_ROW ipv6{};
    InitializeIpInterfaceEntry(&ipv6);
    ipv6.Family = AF_INET6;
    ipv6.InterfaceLuid.Value = interfaceLuid;
    const auto ipv4Result = nativeApi_->getIpInterface(&ipv4);
    if (ipv4Result != NO_ERROR) {
        (void)managedAwgFailure(3201U, ipv4Result);
        return std::nullopt;
    }
    // No IPv6 stack on the interface (IPv6 disabled): its MTU stays unknown
    // and is never written or restored.
    const auto ipv6Result = nativeApi_->getIpInterface(&ipv6);
    if (ipv6Result != NO_ERROR && ipv6Result != ERROR_NOT_FOUND) {
        (void)managedAwgFailure(3202U, ipv6Result);
        return std::nullopt;
    }
    const bool absent = ipv6Result == ERROR_NOT_FOUND && ipv6Absent(interfaceLuid, true);
    if (ipv6Result == ERROR_NOT_FOUND && !absent) { (void)managedAwgFailure(3202U, ipv6Result); return std::nullopt; }
    auto snapshot = nativeApi_->readDnsForPlan(interfaceLuid, absent);
    if (!snapshot.has_value() ||
        !dnsSnapshotBounded(*snapshot)) {
        return std::nullopt;
    }
    snapshot->ipv4Mtu = ipv4.NlMtu;
    if (ipv6Result == NO_ERROR) {
        snapshot->ipv6Mtu = ipv6.NlMtu;
    } else {
        snapshot->ipv6Mtu.reset();
    }
    return snapshot;
}

bool WindowsWireGuardIpHelperApi::addAddress(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& address)
{
    if (interfaceLuid == 0U || !validPrefix(address)) {
        return false;
    }
    const auto row = addressRow(interfaceLuid, address);
    const auto result = nativeApi_->createAddress(&row);
    return result == NO_ERROR ||
        (address.address.family == WireGuardAddressFamily::Ipv6 &&
         missingObject(result) && ipv6Absent(interfaceLuid, true)) || managedAwgFailure(3210U, result);
}

bool WindowsWireGuardIpHelperApi::addStandbyProbeAddress(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& address)
{
    if (!interfaceLuid || !validPrefix(address) ||
        address.prefixLength != (address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)) return false;
    auto row = addressRow(interfaceLuid, address);
    row.SkipAsSource = TRUE;
    const auto created = nativeApi_->createAddress(&row);
    return created == NO_ERROR || (address.address.family == WireGuardAddressFamily::Ipv6 &&
        missingObject(created) && ipv6Absent(interfaceLuid, true)) || managedAwgFailure(3211U, created);
}

bool WindowsWireGuardIpHelperApi::standbyProbeRouteSafe(
    const std::uint64_t interfaceLuid, const WireGuardAddressFamily family)
{
    if (!interfaceLuid) return false;
    MIB_IPINTERFACE_ROW standby{}; InitializeIpInterfaceEntry(&standby);
    standby.InterfaceLuid.Value = interfaceLuid; standby.Family = nativeFamily(family);
    const auto result = nativeApi_->getIpInterface(&standby);
    if (family == WireGuardAddressFamily::Ipv6 && missingObject(result) && ipv6Absent(interfaceLuid, true)) return true;
    if (result != NO_ERROR || standby.InterfaceLuid.Value != interfaceLuid || standby.Family != nativeFamily(family))
        return managedAwgFailure(3260U, result);
    const auto rows = nativeApi_->routeSnapshot();
    const auto interfaces = nativeApi_->ipInterfaceSnapshot();
    if (!rows || !interfaces) return managedAwgFailure(3261U);
    const auto metric = static_cast<std::uint64_t>(WindowsStandbyProbeRouteMetric) + standby.Metric;
    const WireGuardIpAddress zero{.family = family};
    // Requiring a better complete default (or both split-default halves),
    // rather than sampled destinations, covers every unbound destination.
    bool firstHalf = false, secondHalf = false;
    for (const auto& route : *rows) {
        if (!route.InterfaceLuid.Value || route.InterfaceLuid.Value == interfaceLuid ||
            route.DestinationPrefix.PrefixLength > 1U || route.ValidLifetime == 0U ||
            route.Metric >= WindowsStandbyProbeRouteMetric) continue;
        for (const auto& ip : *interfaces) {
            if (ip.InterfaceLuid.Value == route.InterfaceLuid.Value && ip.Family == nativeFamily(family) &&
                ip.Connected && !ip.DisableDefaultRoutes) {
                if (route.DestinationPrefix.PrefixLength == 0U &&
                    addressMatches(route.DestinationPrefix.Prefix, zero) &&
                    static_cast<std::uint64_t>(route.Metric) + ip.Metric < metric) return true;
                if (route.DestinationPrefix.PrefixLength == 1U) {
                    if (addressMatches(route.DestinationPrefix.Prefix, zero)) firstHalf = true;
                    auto upper = zero; upper.bytes[0] = 0x80U;
                    if (addressMatches(route.DestinationPrefix.Prefix, upper)) secondHalf = true;
                }
            }
        }
    }
    return (firstHalf && secondHalf) || managedAwgFailure(3262U);
}

bool WindowsWireGuardIpHelperApi::standbyProbeActiveRoutesPreferred(
    const std::uint64_t activeLuid, const std::uint64_t probeLuid,
    const std::vector<WireGuardIpPrefix>& routes)
{
    if (!activeLuid || !probeLuid || activeLuid == probeLuid || routes.empty() ||
        routes.size() > MaximumWindowsInverseRoutes) return false;
    const auto readIdentity = [this](const std::uint64_t luid) -> std::optional<MIB_IF_ROW2> {
        MIB_IF_ROW2 row{}; row.InterfaceLuid.Value = luid;
        const auto status = nativeApi_->getIfEntry(&row);
        if (status != NO_ERROR || row.InterfaceLuid.Value != luid || !row.InterfaceIndex) {
            (void)managedAwgFailure(3263U, status); return std::nullopt;
        }
        const GUID empty{};
        if (std::memcmp(&row.InterfaceGuid, &empty, sizeof(GUID)) == 0) return std::nullopt;
        return row;
    };
    const auto active = readIdentity(activeLuid), probe = readIdentity(probeLuid);
    if (!active || !probe || active->InterfaceIndex == probe->InterfaceIndex ||
        std::memcmp(&active->InterfaceGuid, &probe->InterfaceGuid, sizeof(GUID)) == 0) return false;
    std::array<std::optional<MIB_IPINTERFACE_ROW>, 2U> activeFamilies, probeFamilies;
    const auto readFamily = [this](const MIB_IF_ROW2& identity, const ADDRESS_FAMILY family,
                                  const bool requireConnected)
        -> std::optional<MIB_IPINTERFACE_ROW> {
        MIB_IPINTERFACE_ROW row{}; InitializeIpInterfaceEntry(&row);
        row.InterfaceLuid = identity.InterfaceLuid; row.Family = family;
        const auto status = nativeApi_->getIpInterface(&row);
        if (status != NO_ERROR || row.Family != family ||
            row.InterfaceLuid.Value != identity.InterfaceLuid.Value ||
            row.InterfaceIndex != identity.InterfaceIndex || (requireConnected && !row.Connected) ||
            row.DisableDefaultRoutes) {
            (void)managedAwgFailure(3264U, status); return std::nullopt;
        }
        return row;
    };
    for (const auto& route : routes) {
        if ((route.address.family != WireGuardAddressFamily::Ipv4 &&
                route.address.family != WireGuardAddressFamily::Ipv6) || !validPrefix(route)) return false;
        for (std::size_t bit = route.prefixLength; bit < route.address.bytes.size() * 8U; ++bit)
            if (route.address.bytes[bit / 8U] & (0x80U >> (bit % 8U))) return false;
        const auto family = nativeFamily(route.address.family);
        const auto index = family == AF_INET ? 0U : 1U;
        if (!activeFamilies[index]) {
            activeFamilies[index] = readFamily(*active, family, true);
            // This proof is also needed before installing a losing route on
            // the still-Down probe. Compare exact future costs now; the full
            // post-Up standby observation separately requires Connected.
            probeFamilies[index] = readFamily(*probe, family, false);
            if (!activeFamilies[index] || !probeFamilies[index]) return false;
        }
        auto row = routeRow(activeLuid, route);
        const WireGuardIpAddress onLink{.family = route.address.family};
        const auto status = nativeApi_->getRoute(&row);
        if (status != NO_ERROR || row.InterfaceLuid.Value != activeLuid ||
            row.InterfaceIndex != active->InterfaceIndex ||
            row.DestinationPrefix.PrefixLength != route.prefixLength ||
            !addressMatches(row.DestinationPrefix.Prefix, route.address) || !addressMatches(row.NextHop, onLink) ||
            row.Metric != WireGuardRouteMetric || row.Protocol != MIB_IPPROTO_NETMGMT || row.Loopback ||
            row.AutoconfigureAddress || row.Publish || !permanentRoute(row)) return managedAwgFailure(3265U, status);
        const auto activeMetric = static_cast<std::uint64_t>(row.Metric) + activeFamilies[index]->Metric;
        const auto probeMetric = static_cast<std::uint64_t>(WindowsStandbyProbeRouteMetric) +
            probeFamilies[index]->Metric;
        if (activeMetric >= probeMetric) return false;
    }
    // No route or interface has been changed. Recheck identities and metrics
    // after the complete read so replacement/readback races cannot certify a
    // cheaper capture route on another interface generation.
    const auto activeAfter = readIdentity(activeLuid), probeAfter = readIdentity(probeLuid);
    if (!activeAfter || !probeAfter || activeAfter->InterfaceIndex != active->InterfaceIndex ||
        probeAfter->InterfaceIndex != probe->InterfaceIndex ||
        std::memcmp(&activeAfter->InterfaceGuid, &active->InterfaceGuid, sizeof(GUID)) != 0 ||
        std::memcmp(&probeAfter->InterfaceGuid, &probe->InterfaceGuid, sizeof(GUID)) != 0) return false;
    for (std::size_t index = 0U; index < activeFamilies.size(); ++index) {
        if (!activeFamilies[index]) continue;
        const ADDRESS_FAMILY family = index == 0U ? AF_INET : AF_INET6;
        const auto activeAfterFamily = readFamily(*activeAfter, family, true);
        const auto probeAfterFamily = readFamily(*probeAfter, family, false);
        if (!activeAfterFamily || !probeAfterFamily ||
            activeAfterFamily->Metric != activeFamilies[index]->Metric ||
            probeAfterFamily->Metric != probeFamilies[index]->Metric) return false;
    }
    return true;
}

bool WindowsWireGuardIpHelperApi::claimAddress(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& address)
{
    if (interfaceLuid == 0U || !validPrefix(address)) {
        return false;
    }
    auto row = addressRow(interfaceLuid, address);
    const auto result = nativeApi_->getAddress(&row);
    if (address.address.family == WireGuardAddressFamily::Ipv6 &&
        missingObject(result) && ipv6Absent(interfaceLuid, true)) {
        return true;
    }
    if (result != NO_ERROR ||
        row.InterfaceLuid.Value != interfaceLuid ||
        row.OnLinkPrefixLength != address.prefixLength ||
        row.DadState != IpDadStatePreferred) {
        return false;
    }
    return addressMatches(row.Address, address.address);
}

bool WindowsWireGuardIpHelperApi::removeAddress(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& address) noexcept
{
    if (interfaceLuid == 0U || !validPrefix(address)) {
        return false;
    }
    const auto row = addressRow(interfaceLuid, address);
    const auto result = nativeApi_->deleteAddress(&row);
    return deletionSucceeded(result);
}

bool WindowsWireGuardIpHelperApi::claimUserspaceAddress(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& address)
{
    if (interfaceLuid == 0U || !validPrefix(address)) return false;
    auto row = addressRow(interfaceLuid, address);
    const auto result = nativeApi_->getAddress(&row);
    if (address.address.family == WireGuardAddressFamily::Ipv6 &&
        missingObject(result) && ipv6Absent(interfaceLuid, true)) return true;
    return result == NO_ERROR &&
        row.InterfaceLuid.Value == interfaceLuid &&
        row.OnLinkPrefixLength == address.prefixLength &&
        row.DadState == IpDadStatePreferred && row.SkipAsSource == FALSE &&
        addressMatches(row.Address, address.address);
}

bool WindowsWireGuardIpHelperApi::setMtu(
    const std::uint64_t interfaceLuid,
    const WireGuardAddressFamily family,
    const std::uint32_t mtu)
{
    return writeMtu(interfaceLuid, family, mtu, false);
}

bool WindowsWireGuardIpHelperApi::restoreMtu(
    const std::uint64_t interfaceLuid,
    const WireGuardAddressFamily family,
    const std::optional<std::uint32_t> mtu) noexcept
{
    // A restore whose interface has already gone has nothing left to undo.
    // This is the ordinary case on the WireGuard teardown path: the adapter
    // handle is closed — destroying the adapter — before permits are
    // withdrawn, and the per-family IP interface is unregistered before the
    // interface row itself disappears. Reporting that as a cleanup failure
    // quarantines the leg for the life of the process and, because the leg is
    // journaled, for every later run as well.
    // No captured IPv6 MTU means the interface had no IPv6 stack: nothing was
    // changed there, so nothing has to be put back.
    if (!mtu.has_value()) {
        return family == WireGuardAddressFamily::Ipv6;
    }
    return writeMtu(interfaceLuid, family, *mtu, true);
}

bool WindowsWireGuardIpHelperApi::addRoute(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& route)
{
    if (interfaceLuid == 0U || !validPrefix(route)) {
        return false;
    }
    const auto row = routeRow(interfaceLuid, route);
    const auto result = nativeApi_->createRoute(&row);
    return result == NO_ERROR ||
        (route.address.family == WireGuardAddressFamily::Ipv6 &&
         missingObject(result) && ipv6Absent(interfaceLuid, true));
}

bool WindowsWireGuardIpHelperApi::removeRoute(
    const std::uint64_t interfaceLuid,
    const WireGuardIpPrefix& route) noexcept
{
    if (interfaceLuid == 0U || !validPrefix(route)) {
        return false;
    }
    const auto row = routeRow(interfaceLuid, route);
    const auto result = deleteRouteWithDiagnostics(*nativeApi_, row, 4U);
    return deletionSucceeded(result);
}

WindowsOwnedRouteCreateResult WindowsWireGuardIpHelperApi::createOwnedRoute(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid)
{
    return createOwnedRouteWithMetric(interfaceLuid, route, guid, WireGuardRouteMetric);
}

WindowsOwnedRouteCreateResult WindowsWireGuardIpHelperApi::createOwnedStandbyProbeRoute(
    const std::uint64_t luid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid)
{
    if (!validPrefix(route) || !standbyProbeRouteSafe(luid, route.address.family)) return WindowsOwnedRouteCreateResult::Failure;
    return createOwnedRouteWithMetric(luid, route, guid, WindowsStandbyProbeRouteMetric);
}

WindowsOwnedRouteCreateResult WindowsWireGuardIpHelperApi::createOwnedRouteWithMetric(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& route,
    const WindowsRouteInterfaceGuid& guid, const std::uint32_t metric)
{
    if (interfaceLuid == 0U || !validPrefix(route)) return WindowsOwnedRouteCreateResult::Failure;
    const auto owned = ownedRouteInterfaceExists(interfaceLuid, guid);
    if (!owned || !*owned) return WindowsOwnedRouteCreateResult::Failure;
    auto row = routeRow(interfaceLuid, route);
    row.Metric = metric;
    row.Immortal = FALSE;
    row.ValidLifetime = WindowsOwnedRouteUnpublishedLifetimeSeconds;
    row.PreferredLifetime = WindowsOwnedRouteUnpublishedLifetimeSeconds;
    const auto result = nativeApi_->createRoute(&row);
    if (result == NO_ERROR) return WindowsOwnedRouteCreateResult::Created;
    if (result == ERROR_OBJECT_ALREADY_EXISTS || result == ERROR_ALREADY_EXISTS)
    {
        (void)managedAwgFailure(3230U, result);
        return WindowsOwnedRouteCreateResult::AlreadyExists;
    }
    if (route.address.family == WireGuardAddressFamily::Ipv6 &&
        missingObject(result) && ipv6Absent(interfaceLuid, true)) return WindowsOwnedRouteCreateResult::NotApplicable;
    (void)managedAwgFailure(3230U, result);
    return WindowsOwnedRouteCreateResult::Failure;
}

bool WindowsWireGuardIpHelperApi::finalizeOwnedRoute(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid)
{
    return finalizeOwnedRouteWithMetric(interfaceLuid, route, guid, WireGuardRouteMetric);
}

bool WindowsWireGuardIpHelperApi::finalizeOwnedStandbyProbeRoute(
    const std::uint64_t luid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid)
{
    return validPrefix(route) && standbyProbeRouteSafe(luid, route.address.family) &&
        finalizeOwnedRouteWithMetric(luid, route, guid, WindowsStandbyProbeRouteMetric);
}

bool WindowsWireGuardIpHelperApi::finalizeOwnedRouteWithMetric(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& route,
    const WindowsRouteInterfaceGuid& guid, const std::uint32_t metric)
{
    if (interfaceLuid == 0U || !validPrefix(route)) return false;
    const auto owned = ownedRouteInterfaceExists(interfaceLuid, guid);
    if (!owned || !*owned) return false;
    auto row = routeRow(interfaceLuid, route);
    row.Metric = metric;
    const auto read = nativeApi_->getRoute(&row);
    const WireGuardIpAddress onLink{.family = route.address.family};
    if (read != NO_ERROR || row.InterfaceLuid.Value != interfaceLuid ||
        row.DestinationPrefix.PrefixLength != route.prefixLength ||
        !addressMatches(row.DestinationPrefix.Prefix, route.address) || !addressMatches(row.NextHop, onLink) ||
        row.Metric != metric || row.Protocol != MIB_IPPROTO_NETMGMT || !receiptedRouteLifetime(row))
        return managedAwgFailure(3231U, read);
    row.Immortal = TRUE;
    row.ValidLifetime = row.PreferredLifetime = 0xffffffffU;
    const auto write = nativeApi_->setRoute(&row);
    if (write != NO_ERROR) return managedAwgFailure(3232U, write);
    // Online requires readback of the durable lifetime, not just Set success.
    auto published = routeRow(interfaceLuid, route);
    published.Metric = metric;
    const auto readback = nativeApi_->getRoute(&published);
    return (readback == NO_ERROR &&
        published.InterfaceLuid.Value == interfaceLuid &&
        published.DestinationPrefix.PrefixLength == route.prefixLength &&
        addressMatches(published.DestinationPrefix.Prefix, route.address) &&
        addressMatches(published.NextHop, onLink) && published.Metric == metric &&
        published.Protocol == MIB_IPPROTO_NETMGMT && permanentRoute(published)) || managedAwgFailure(3233U, readback);
}

bool WindowsWireGuardIpHelperApi::removeOwnedRoute(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) noexcept
{
    return removeOwnedRouteWithMetric(interfaceLuid, route, guid, WireGuardRouteMetric);
}

bool WindowsWireGuardIpHelperApi::removeOwnedStandbyProbeRoute(
    const std::uint64_t luid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) noexcept
{
    return validPrefix(route) && removeOwnedRouteWithMetric(luid, route, guid, WindowsStandbyProbeRouteMetric);
}

bool WindowsWireGuardIpHelperApi::removeOwnedRouteWithMetric(
    const std::uint64_t interfaceLuid, const WireGuardIpPrefix& route,
    const WindowsRouteInterfaceGuid& guid, const std::uint32_t metric) noexcept
{
    if (interfaceLuid == 0U || !validPrefix(route)) return false;
    const auto owned = ownedRouteInterfaceExists(interfaceLuid, guid);
    if (!owned || !*owned) return false;
    auto row = routeRow(interfaceLuid, route);
    row.Metric = metric;
    const auto read = nativeApi_->getRoute(&row);
    if (missingObject(read)) return true;
    const WireGuardIpAddress onLink{.family = route.address.family};
    if (read != NO_ERROR || row.InterfaceLuid.Value != interfaceLuid ||
        row.DestinationPrefix.PrefixLength != route.prefixLength ||
        !addressMatches(row.DestinationPrefix.Prefix, route.address) || !addressMatches(row.NextHop, onLink) ||
        row.Metric != metric || row.Protocol != MIB_IPPROTO_NETMGMT ||
        !receiptedRouteLifetime(row))
        return false;
    return deletionSucceeded(deleteRouteWithDiagnostics(*nativeApi_, row, 5U));
}

WindowsLanUnderlayCreateResult WindowsWireGuardIpHelperApi::createOwnedPhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid)
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return WindowsLanUnderlayCreateResult::Failure;
    const auto owned = ownedRouteInterfaceExists(route.interfaceLuid, guid);
    if (!owned || !*owned) return WindowsLanUnderlayCreateResult::Failure;
    auto row = physicalEndpointRow(route);
    row.Immortal = FALSE;
    row.ValidLifetime = row.PreferredLifetime = WindowsOwnedRouteUnpublishedLifetimeSeconds;
    const auto result = nativeApi_->createRoute(&row);
    // A pre-existing permanent physical row may be borrowed read-only, so an
    // AlreadyExists answer is not itself a failed startup operation.
    if (result != NO_ERROR && result != ERROR_OBJECT_ALREADY_EXISTS && result != ERROR_ALREADY_EXISTS)
        (void)managedAwgFailure(3240U, result);
    return result == NO_ERROR ? WindowsLanUnderlayCreateResult::Created :
        result == ERROR_OBJECT_ALREADY_EXISTS || result == ERROR_ALREADY_EXISTS
            ? WindowsLanUnderlayCreateResult::AlreadyExists : WindowsLanUnderlayCreateResult::Failure;
}

bool WindowsWireGuardIpHelperApi::canBorrowPermanentPhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid)
{
    return existingPermanentPhysicalEndpointRoute(route, guid).has_value();
}

std::optional<WindowsLanUnderlayRoute> WindowsWireGuardIpHelperApi::existingPermanentPhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid)
{
    if (!isValidWindowsPhysicalEndpointRoute(route) ||
        ownedRouteInterfaceExists(route.interfaceLuid, guid) != std::optional<bool>{true}) return std::nullopt;
    auto row = physicalEndpointRow(route);
    auto actual = route;
    const auto status = nativeApi_->getRoute(&row);
    if (status != NO_ERROR || !useExistingPhysicalEndpointRow(actual, row) ||
        !nativeApi_->observePhysicalEndpointUnderlay(actual) ||
        ownedRouteInterfaceExists(route.interfaceLuid, guid) != std::optional<bool>{true}) {
        (void)managedAwgFailure(3245U, status); return std::nullopt;
    }
    return actual;
}

bool WindowsWireGuardIpHelperApi::finalizeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid)
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return false;
    const auto owned = ownedRouteInterfaceExists(route.interfaceLuid, guid);
    if (!owned || !*owned) return false;
    auto row = physicalEndpointRow(route);
    const auto read = nativeApi_->getRoute(&row);
    if (read != NO_ERROR || row.InterfaceLuid.Value != route.interfaceLuid ||
        row.DestinationPrefix.PrefixLength != physicalEndpointPrefixLength(route) ||
        !addressMatches(row.DestinationPrefix.Prefix, route.destination) ||
        !addressMatches(row.NextHop, route.nextHop) || row.Metric != route.metric ||
        row.Protocol != MIB_IPPROTO_NETMGMT || !receiptedRouteLifetime(row)) return managedAwgFailure(3241U, read);
    row.Immortal = TRUE;
    row.ValidLifetime = row.PreferredLifetime = 0xffffffffU;
    const auto write = nativeApi_->setRoute(&row);
    if (write != NO_ERROR) return managedAwgFailure(3242U, write);
    auto published = physicalEndpointRow(route);
    const auto readback = nativeApi_->getRoute(&published);
    return (readback == NO_ERROR &&
        published.InterfaceLuid.Value == route.interfaceLuid &&
        published.DestinationPrefix.PrefixLength == physicalEndpointPrefixLength(route) &&
        addressMatches(published.DestinationPrefix.Prefix, route.destination) &&
        addressMatches(published.NextHop, route.nextHop) && published.Metric == route.metric &&
        published.Protocol == MIB_IPPROTO_NETMGMT && permanentRoute(published)) || managedAwgFailure(3243U, readback);
}

bool WindowsWireGuardIpHelperApi::removeOwnedPhysicalEndpointRoute(
    const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) noexcept
{
    const auto owned = ownedRouteInterfaceExists(route.interfaceLuid, guid);
    return owned && *owned && removePhysicalEndpointRoute(route);
}

std::optional<WindowsRouteInterfaceGuid> WindowsWireGuardIpHelperApi::routeInterfaceGuid(const std::uint64_t luid) noexcept
{
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luid;
    if (!luid) { (void)managedAwgFailure(3250U); return std::nullopt; }
    const auto status = nativeApi_->getIfEntry(&row);
    if (status != NO_ERROR || row.InterfaceLuid.Value != luid) { (void)managedAwgFailure(3250U, status); return std::nullopt; }
    WindowsRouteInterfaceGuid guid{};
    std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
    if (std::ranges::all_of(guid, [](auto byte) { return byte == 0U; })) return std::nullopt;
    return guid;
}

std::optional<bool> WindowsWireGuardIpHelperApi::ownedRouteInterfaceExists(
    const std::uint64_t luid, const WindowsRouteInterfaceGuid& guid) noexcept
{
    if (!luid || std::ranges::all_of(guid, [](auto byte) { return byte == 0U; })) return std::nullopt;
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luid;
    const auto result = nativeApi_->getIfEntry(&row);
    if (missingObject(result)) return false;
    if (result != NO_ERROR || row.InterfaceLuid.Value != luid) { (void)managedAwgFailure(3251U, result); return std::nullopt; }
    return std::memcmp(guid.data(), &row.InterfaceGuid, guid.size()) == 0;
}

bool WindowsWireGuardIpHelperApi::physicalEndpointRouteAbsent(const WindowsLanUnderlayRoute& route) noexcept
{
    if (!isValidWindowsPhysicalEndpointRoute(route)) return false;
    auto row = physicalEndpointRow(route);
    return missingObject(nativeApi_->getRoute(&row));
}

bool WindowsWireGuardIpHelperApi::addLanRoute(const std::uint64_t luid, const WireGuardIpPrefix& route,
    const std::optional<WireGuardIpAddress>& gateway)
{
    if (!gateway) return addRoute(luid, route);
    if (luid == 0U || !isValidOpenVpnLanRoutes(std::span{&route, 1U}) ||
        gateway->family != WireGuardAddressFamily::Ipv4 || !isValidWireGuardEndpointAddress(*gateway)) return false;
    auto row = routeRow(luid, route);
    copyAddress(*gateway, row.NextHop);
    return nativeApi_->createRoute(&row) == NO_ERROR;
}

bool WindowsWireGuardIpHelperApi::removeLanRoute(const std::uint64_t luid, const WireGuardIpPrefix& route,
    const std::optional<WireGuardIpAddress>& gateway) noexcept
{
    if (!gateway) return removeRoute(luid, route);
    if (luid == 0U || !isValidOpenVpnLanRoutes(std::span{&route, 1U}) ||
        gateway->family != WireGuardAddressFamily::Ipv4 || !isValidWireGuardEndpointAddress(*gateway)) return false;
    auto row = routeRow(luid, route);
    copyAddress(*gateway, row.NextHop);
    const auto read = nativeApi_->getRoute(&row);
    if (read == ERROR_NOT_FOUND || read == ERROR_FILE_NOT_FOUND) return true;
    if (read != NO_ERROR || row.InterfaceLuid.Value != luid ||
        row.DestinationPrefix.PrefixLength != route.prefixLength ||
        !addressMatches(row.DestinationPrefix.Prefix, route.address) || !addressMatches(row.NextHop, *gateway) ||
        row.Metric != WireGuardRouteMetric || row.Protocol != MIB_IPPROTO_NETMGMT || !permanentRoute(row)) return false;
    return deletionSucceeded(deleteRouteWithDiagnostics(*nativeApi_, row, 6U));
}

bool WindowsWireGuardIpHelperApi::setDns(
    const std::uint64_t interfaceLuid,
    const std::span<const WireGuardIpAddress> servers)
{
    if (interfaceLuid == 0U || servers.empty() ||
        servers.size() > MaximumWireGuardDnsServers) {
        return false;
    }
    WindowsWireGuardNetworkSnapshot desired{
        .dnsServers =
            std::vector<WireGuardIpAddress>(
                servers.begin(), servers.end()),
        .profileDnsServers =
            std::vector<WireGuardIpAddress>(
                servers.begin(), servers.end()),
    };
    canonicalizeDnsFamilies(desired.dnsServers);
    canonicalizeDnsFamilies(desired.profileDnsServers);
    const bool absent = ipv6Absent(interfaceLuid);
    if (std::ranges::any_of(desired.dnsServers, [](const auto& server) {
            return server.family == WireGuardAddressFamily::Ipv6;
        }) && absent) {
        std::erase_if(desired.dnsServers, [](const auto& server) { return server.family == WireGuardAddressFamily::Ipv6; });
        std::erase_if(desired.profileDnsServers, [](const auto& server) { return server.family == WireGuardAddressFamily::Ipv6; });
        if (desired.dnsServers.empty()) return false;
    }
    return writeDnsAndConfirm(*nativeApi_, interfaceLuid, desired, absent);
}

bool WindowsWireGuardIpHelperApi::restoreDns(
    const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkSnapshot&
        snapshot) noexcept
{
    try {
        if (interfaceLuid == 0U || !dnsSnapshotBounded(snapshot)) return false;
        auto desired = snapshot;
        canonicalizeDnsFamilies(desired.dnsServers);
        canonicalizeDnsFamilies(desired.profileDnsServers);
        return writeDnsAndConfirm(*nativeApi_, interfaceLuid, desired, ipv6Absent(interfaceLuid));
    } catch (...) { return false; }
}

bool WindowsWireGuardIpHelperApi::observe(
    const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkPlan& expected)
{
    return observeInternal(interfaceLuid, expected, true);
}

bool WindowsWireGuardIpHelperApi::observePromotingStandbyProbe(const std::uint64_t luid,
    const WindowsWireGuardNetworkPlan& expected, const WindowsRouteInterfaceGuid& guid)
{
    const auto before = ownedRouteInterfaceExists(luid, guid);
    if (expected.role != WindowsWireGuardNetworkPlanRole::ProbeStandby || !before || !*before ||
        !observeInternal(luid, expected, false)) return false;
    const auto after = ownedRouteInterfaceExists(luid, guid);
    return after && *after;
}

bool WindowsWireGuardIpHelperApi::observeStagedRoutingPayload(const std::uint64_t luid,
    const WindowsWireGuardNetworkPlan& expected)
{
    // New physical bypass routes do not enter the permitted route-safety
    // exceptions until the WFP transaction commits. Verify exact local rows
    // now, and verify the full resulting route preference after publication.
    return observeInternal(luid, expected, false);
}

bool WindowsWireGuardIpHelperApi::observeRoutingRoutePreference(const std::uint64_t luid,
    const std::span<const WireGuardIpPrefix> routes)
{
    if (routes.empty()) return true;
    const auto table = nativeApi_->routeSnapshot();
    const auto interfaces = nativeApi_->ipInterfaceSnapshot();
    if (!table || !interfaces) return false;
    const auto findFamily = [&](const std::uint64_t owner, const ADDRESS_FAMILY family) {
        return std::ranges::find_if(*interfaces, [=](const auto& ip) {
            return ip.InterfaceLuid.Value == owner && ip.Family == family;
        });
    };
    for (const auto& prefix : routes) {
        const auto family = nativeFamily(prefix.address.family);
        const auto active = findFamily(luid, family);
        if (active == interfaces->end() && family == AF_INET6 && ipv6Absent(luid, true)) continue;
        if (active == interfaces->end() || !active->Connected ||
            (prefix.prefixLength == 0U && active->DisableDefaultRoutes)) return false;
        const auto activeMetric = static_cast<std::uint64_t>(active->Metric) + WireGuardRouteMetric;
        for (const auto& row : *table) {
            if (row.InterfaceLuid.Value == luid || !row.ValidLifetime || row.Loopback ||
                row.DestinationPrefix.Prefix.si_family != family) continue;
            const auto length = row.DestinationPrefix.PrefixLength;
            const bool samePrefix = length == prefix.prefixLength &&
                addressMatches(row.DestinationPrefix.Prefix, prefix.address);
            const bool competingHalf = prefix.prefixLength == 0U && length == 1U &&
                std::ranges::none_of(routes, [&](const auto& own) {
                    return own.prefixLength == 1U && addressMatches(row.DestinationPrefix.Prefix, own.address);
                });
            if (!samePrefix && !competingHalf) continue;
            const auto other = findFamily(row.InterfaceLuid.Value, family);
            if (other == interfaces->end()) return false;
            if (!other->Connected || (length == 0U && other->DisableDefaultRoutes)) continue;
            if (competingHalf || activeMetric >= static_cast<std::uint64_t>(other->Metric) + row.Metric) {
                diagnostics::record(diagnostics::Event::RuntimeFailure, {
                    {diagnostics::Field::Operation, 117U}, {diagnostics::Field::ProbeStage, 13U},
                    {diagnostics::Field::InterfaceLuid, luid}, {diagnostics::Field::Error, activeMetric},
                    {diagnostics::Field::Count, static_cast<std::uint64_t>(other->Metric) + row.Metric},
                });
                return false;
            }
        }
    }
    return true;
}

bool WindowsWireGuardIpHelperApi::ownedUserspaceLocalRoute(
    const MIB_IPFORWARD_ROW2& route, const WireGuardIpPrefix& prefix,
    const std::optional<std::uint64_t> exactLease)
{
    // Starting a second managed child publishes its connected /30 and /126
    // rows before its payload role is prepared. Those local rows are not an
    // Internet capture by a foreign VPN. Never exempt the whole CGNAT/Teredo
    // ranges: require this exact fixed slot, a current endpoint lifetime lease,
    // its live GUID/LUID/index and its exact assigned address on both sides of
    // the read. Public/static routes on that same interface remain competing.
    if (route.Protocol != MIB_IPPROTO_LOCAL || !route.InterfaceLuid.Value || !route.InterfaceIndex ||
        !addressMatches(route.NextHop, WireGuardIpAddress{.family = prefix.address.family})) return false;
    const std::scoped_lock lock(managedEndpointMutex_);
    for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            const auto& identity = windowsUserspaceSlotIdentity(engine, slot);
            const auto& address = prefix.address.family == WireGuardAddressFamily::Ipv4
                ? identity.ipv4Address : identity.ipv6Address;
            if (!userspaceEndpoints_.contains(identity.endpointLeaseKey)) continue;
            if (exactLease) {
                if (*exactLease != identity.endpointLeaseKey ||
                    !windowsManagedAwgNativeRouteAllowed({.interfaceAddresses = {address}}, prefix,
                        WireGuardIpAddress{.family = prefix.address.family}, route.Metric, route.Protocol, route.Origin))
                    continue;
            } else if (!prefixContains(address, prefix)) {
                continue;
            }
            MIB_IF_ROW2 before{};
            before.InterfaceLuid = route.InterfaceLuid;
            if (nativeApi_->getIfEntry(&before) != NO_ERROR || before.InterfaceLuid.Value != route.InterfaceLuid.Value ||
                before.InterfaceIndex != route.InterfaceIndex ||
                std::memcmp(&before.InterfaceGuid, identity.adapterGuid.data(), identity.adapterGuid.size()) != 0) return false;
            const auto addressCurrent = [&] {
                auto observed = addressRow(route.InterfaceLuid.Value, address);
                return nativeApi_->getAddress(&observed) == NO_ERROR &&
                    observed.InterfaceLuid.Value == route.InterfaceLuid.Value && observed.InterfaceIndex == before.InterfaceIndex &&
                    addressMatches(observed.Address, address.address) &&
                    observed.OnLinkPrefixLength == address.prefixLength && !observed.SkipAsSource &&
                    observed.DadState == IpDadStatePreferred && observed.ValidLifetime;
            };
            if (!addressCurrent()) return false;
            MIB_IF_ROW2 after{};
            after.InterfaceLuid = route.InterfaceLuid;
            return nativeApi_->getIfEntry(&after) == NO_ERROR && after.InterfaceLuid.Value == route.InterfaceLuid.Value &&
                after.InterfaceIndex == before.InterfaceIndex &&
                std::memcmp(&after.InterfaceGuid, &before.InterfaceGuid, sizeof(GUID)) == 0 && addressCurrent();
        }
    }
    return false;
}

bool WindowsWireGuardIpHelperApi::userspacePayloadRoutesPreferred(
    const std::uint64_t luid, const WindowsWireGuardNetworkPlan& expected, const bool absentIpv6,
    std::uint64_t& failureDetail)
{
    const auto failed = [&failureDetail](const std::uint64_t detail) { failureDetail = detail; return false; };
    if (!luid || expected.routes.empty() || expected.routes.size() > MaximumWindowsInverseRoutes) return failed(1U);
    const auto identity = [this, luid]() -> std::optional<MIB_IF_ROW2> {
        MIB_IF_ROW2 row{}; row.InterfaceLuid.Value = luid;
        const GUID empty{};
        if (nativeApi_->getIfEntry(&row) != NO_ERROR || row.InterfaceLuid.Value != luid ||
            !row.InterfaceIndex || std::memcmp(&row.InterfaceGuid, &empty, sizeof(GUID)) == 0) return std::nullopt;
        return row;
    };
    const auto before = identity();
    if (!before) return failed(2U);
    const auto family = [this, luid, &before](const ADDRESS_FAMILY value) -> std::optional<MIB_IPINTERFACE_ROW> {
        MIB_IPINTERFACE_ROW row{}; InitializeIpInterfaceEntry(&row);
        row.InterfaceLuid.Value = luid; row.Family = value;
        if (nativeApi_->getIpInterface(&row) != NO_ERROR || row.InterfaceLuid.Value != luid ||
            row.InterfaceIndex != before->InterfaceIndex || row.Family != value ||
            !row.Connected || row.DisableDefaultRoutes) return std::nullopt;
        return row;
    };
    std::array<std::optional<MIB_IPINTERFACE_ROW>, 2U> activeFamilies;
    for (const auto& route : expected.routes) {
        if (!validPrefix(route)) return failed(3U);
        if (route.address.family == WireGuardAddressFamily::Ipv6 && absentIpv6) continue;
        const auto index = route.address.family == WireGuardAddressFamily::Ipv4 ? 0U : 1U;
        if (!activeFamilies[index]) {
            activeFamilies[index] = family(nativeFamily(route.address.family));
            if (!activeFamilies[index]) return failed(4U);
        }
    }
    const auto routes = nativeApi_->routeSnapshot();
    const auto interfaces = nativeApi_->ipInterfaceSnapshot();
    if (!routes || !interfaces || routes->size() > MaximumWindowsRouteTableEntries ||
        interfaces->size() > 1024U) return failed(5U);
    // Earlier per-row getRoute calls cannot witness a later table snapshot:
    // a route may disappear or change between those reads. Every coverage
    // witness below must exist exactly once in this same captured table.
    for (const auto& own : expected.routes) {
        if (own.address.family == WireGuardAddressFamily::Ipv6 && absentIpv6) continue;
        const MIB_IPFORWARD_ROW2* observed = nullptr;
        for (const auto& row : *routes) {
            if (row.InterfaceLuid.Value != luid || row.DestinationPrefix.PrefixLength != own.prefixLength ||
                !addressMatches(row.DestinationPrefix.Prefix, own.address)) continue;
            if (observed) return failed(6U);
            observed = &row;
        }
        const WireGuardIpAddress onLink{.family = own.address.family};
        if (!observed || observed->InterfaceIndex != before->InterfaceIndex ||
            !addressMatches(observed->NextHop, expected.lanGateway.value_or(onLink)) ||
            observed->Metric != WireGuardRouteMetric || observed->Protocol != MIB_IPPROTO_NETMGMT ||
            observed->Loopback || observed->AutoconfigureAddress || observed->Publish || !permanentRoute(*observed))
            return failed(7U);
    }
    auto exceptions = nonInternetRoutePrefixes();
    {
        const std::scoped_lock lock(managedEndpointMutex_);
        const auto endpoint = [&](const WireGuardEndpoint& value) {
            exceptions.push_back({.address = value.address,
                .prefixLength = static_cast<std::uint8_t>(value.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)});
        };
        endpoint(expected.endpoint);
        for (const auto& [key, value] : userspaceEndpoints_) { (void)key; endpoint(value); }
        if (const auto bypass = bypassPrefixes_.find(luid); bypass != bypassPrefixes_.end())
            exceptions.insert(exceptions.end(), bypass->second.begin(), bypass->second.end());
    }
    const auto& xrayPrimary = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const auto& xrayReserve = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
    const auto& hy2Primary = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary);
    const auto& hy2Reserve = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Reserve);
    const bool xrayCapture = expected.userspaceEndpointLease == xrayPrimary.endpointLeaseKey ||
        expected.userspaceEndpointLease == xrayReserve.endpointLeaseKey;
    const bool lanComplement = xrayCapture && std::ranges::all_of(wireGuardLanAllowedNetworks(),
        [&](const auto& prefix) { return std::ranges::find(expected.routes, prefix) != expected.routes.end(); });
    std::optional<WindowsDirectLanPolicy> onLinkLan;
    if (xrayCapture && (lanComplement || !leakGuard_->blockingProtectionRequested())) {
        const std::vector excluded{xrayPrimary.adapterGuid, xrayReserve.adapterGuid,
            hy2Primary.adapterGuid, hy2Reserve.adapterGuid};
        const auto underlay = nativeApi_->selectPhysicalEndpointUnderlay(expected.endpoint, excluded);
        if (underlay && underlay->interfaceLuid != luid &&
            underlay->destination == expected.endpoint.address && isValidWindowsPhysicalEndpointRoute(*underlay)) {
            MIB_IF_ROW2 physical{};
            physical.InterfaceLuid.Value = underlay->interfaceLuid;
            if (nativeApi_->getIfEntry(&physical) == NO_ERROR &&
                physical.InterfaceLuid.Value == underlay->interfaceLuid) {
                const auto addresses = nativeApi_->unicastSnapshot(physical.InterfaceLuid.Value);
                if (addresses) {
                    onLinkLan = makeWindowsDirectLanPolicy(std::span(&physical, 1U), *addresses, *routes,
                        physical.InterfaceLuid.Value, excluded, WindowsRasConnectionKind::Unknown, true);
                }
            }
        }
    }
    for (const auto& row : *routes) {
        if (row.InterfaceLuid.Value == luid || !row.ValidLifetime || row.Loopback) continue;
        const auto route = nativePrefix(row.DestinationPrefix);
        if (!route) return failed(8U);
        const auto index = route->address.family == WireGuardAddressFamily::Ipv4 ? 0U : 1U;
        if (prefixCovered(*route, exceptions)) continue;
        if (onLinkLan && row.InterfaceLuid.Value == onLinkLan->underlayLuid &&
            std::ranges::find(onLinkLan->prefixes, *route) != onLinkLan->prefixes.end()) {
            const auto hop = direct_lan_detail::address(row.NextHop);
            if (hop && hop->family == route->address.family &&
                std::ranges::all_of(hop->bytes, [](auto byte) { return byte == 0U; })) continue;
        }
        // Ignore only routes outside this plan's payload space. Include mode
        // therefore validates selected destinations without claiming the rest.
        const bool intersects = std::ranges::any_of(expected.routes, [&](const auto& own) {
            return prefixContains(own, *route) || prefixContains(*route, own);
        });
        if (!intersects) continue;
        const MIB_IPINTERFACE_ROW* foreign = nullptr;
        for (const auto& ip : *interfaces) {
            if (ip.InterfaceLuid.Value != row.InterfaceLuid.Value || ip.Family != row.DestinationPrefix.Prefix.si_family) continue;
            if (foreign) return failed(9U);
            foreign = &ip;
        }
        // A route without its family/metric observation cannot prove safety.
        if (!row.InterfaceLuid.Value || !foreign || !foreign->InterfaceIndex ||
            row.InterfaceIndex != foreign->InterfaceIndex) return failed(10U);
        if (!foreign->Connected) continue;
        if (ownedUserspaceLocalRoute(row, *route)) continue;
        if (!activeFamilies[index]) {
            // Positive absence applies only to this TUN. Another interface
            // may still carry public IPv6, including AAAA traffic. Without a
            // target-family route every connected foreign overlap can win;
            // allow only the same narrow exceptions or unselected ranges.
            for (const auto& own : expected.routes) {
                if (prefixContains(own, *route) && !prefixCovered(*route, exceptions)) return failed(11U);
                if (prefixContains(*route, own) && !prefixCovered(own, exceptions)) return failed(11U);
            }
            continue;
        }
        const auto foreignMetric = static_cast<std::uint64_t>(row.Metric) + foreign->Metric;
        const auto ownMetric = static_cast<std::uint64_t>(WireGuardRouteMetric) + activeFamilies[index]->Metric;
        auto covered = exceptions;
        for (const auto& own : expected.routes)
            if (own.prefixLength > route->prefixLength ||
                (own.prefixLength == route->prefixLength && ownMetric < foreignMetric)) covered.push_back(own);
        for (const auto& own : expected.routes) {
            if (own.address.family != route->address.family || own.prefixLength > route->prefixLength ||
                (own.prefixLength == route->prefixLength && ownMetric < foreignMetric)) continue;
            if (prefixContains(own, *route) && !prefixCovered(*route, covered)) return failed(12U);
        }
    }
    const auto after = identity();
    if (!after || after->InterfaceIndex != before->InterfaceIndex ||
        std::memcmp(&after->InterfaceGuid, &before->InterfaceGuid, sizeof(GUID)) != 0) return failed(13U);
    for (std::size_t index = 0U; index < activeFamilies.size(); ++index) {
        if (!activeFamilies[index]) continue;
        const auto afterFamily = family(index == 0U ? AF_INET : AF_INET6);
        if (!afterFamily || afterFamily->Metric != activeFamilies[index]->Metric) return failed(14U);
    }
    return true;
}

bool WindowsWireGuardIpHelperApi::routePresenceReportDue(RoutePresenceReport report, const bool present) noexcept
{
    try {
        report.reportedAt = std::chrono::steady_clock::now();
        const std::lock_guard lock(routePresenceMutex_);
        // A lost route is always reported and makes its return news again.
        // Health, DNS and protection polls carry different generations: each
        // keeps its own entry, or their alternation would log every poll.
        bool due = true;
        std::erase_if(routePresenceReports_, [&](const auto& entry) {
            if (report.reportedAt - entry.reportedAt >= std::chrono::seconds(60)) return true;
            if (entry.interfaceLuid != report.interfaceLuid || entry.route != report.route) return false;
            if (!present) return true;
            due = due && (entry.interfaceIndex != report.interfaceIndex || entry.generation != report.generation ||
                entry.roleGeneration != report.roleGeneration);
            return false;
        });
        if (!present || !due) return due;
        if (routePresenceReports_.size() >= 32U) routePresenceReports_.erase(routePresenceReports_.begin());
        routePresenceReports_.push_back(report);
    } catch (...) { /* Reporting too often is harmless. */ }
    return true;
}

bool WindowsWireGuardIpHelperApi::observeInternal(const std::uint64_t interfaceLuid,
    const WindowsWireGuardNetworkPlan& expected, const bool requireRouteSafety)
{
    const bool probeStandby = expected.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
    const auto failed = [](const std::uint64_t stage, const ULONG nativeError = NO_ERROR,
                           const std::uint64_t detail = 0U) {
        (void)managedAwgFailure(static_cast<std::uint32_t>(3270U + stage), nativeError);
        // Fixed mismatch categories only; never log addresses, DNS or routes.
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 117U},
            {diagnostics::Field::ProbeStage, stage},
            {diagnostics::Field::SystemError, nativeError},
            {diagnostics::Field::Error, detail},
        });
        return false;
    };
    if (interfaceLuid == 0U) return false;
    {
        const std::scoped_lock lock(managedEndpointMutex_);
        const auto managed = managedEndpoints_.find(interfaceLuid);
        const bool transportOnly = expected.endpointOnly || probeStandby;
        const bool guarded = expected.userspaceEndpointLease
            ? managed == managedEndpoints_.end() && !expected.lanOnly &&
                (transportOnly
                    ? leakGuard_->observeAgentManagedEndpointOnly(interfaceLuid, expected.endpoint)
                    : leakGuard_->observeAgentManagedTunnel(interfaceLuid, expected.endpoint))
            : managed != managedEndpoints_.end()
            ? !expected.lanOnly && !expected.endpointTcp &&
                managed->second == expected.endpoint &&
                (transportOnly
                    ? leakGuard_->observeAgentManagedEndpointOnly(interfaceLuid, expected.endpoint)
                    : leakGuard_->observeAgentManagedTunnel(interfaceLuid, expected.endpoint))
            : expected.lanOnly
                ? leakGuard_->observeLan(interfaceLuid, expected.endpoint, expected.routes,
                    expected.endpointTcp, expected.endpointOnly, expected.viaPrimary)
                : transportOnly
                    ? leakGuard_->observeEndpointOnly(interfaceLuid, expected.endpoint, expected.endpointTcp)
                    : leakGuard_->observe(interfaceLuid, expected.endpoint);
        if (!guarded || (!transportOnly && !leakGuard_->observeSessionIpv6Protection()) ||
            (probeStandby && !leakGuard_->observeStandbyProbeGuard(interfaceLuid))) return failed(1U);
    }
    if (expected.physicalHostRoute &&
        !observePhysicalEndpointRoute(*expected.physicalHostRoute)) {
        return failed(2U);
    }
    if (expected.endpointOnly) {
        const bool xrayUdpStandby = !expected.endpointTcp && expected.userspaceEndpointLease &&
            (*expected.userspaceEndpointLease == windowsUserspaceSlotIdentity(
                ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary).endpointLeaseKey ||
             *expected.userspaceEndpointLease == windowsUserspaceSlotIdentity(
                ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve).endpointLeaseKey);
        if (expected.role == WindowsWireGuardNetworkPlanRole::Standby &&
            (expected.physicalHostRoute || xrayUdpStandby)) {
            const auto snapshot = capture(interfaceLuid);
            const auto routes = nativeApi_->routeSnapshot();
            if (!snapshot) return failed(10U, NO_ERROR, 1U);
            if (!snapshot->dnsServers.empty() || !snapshot->profileDnsServers.empty())
                return failed(10U, NO_ERROR, 2U);
            if (!routes) return failed(10U, NO_ERROR, 3U);
            WindowsWireGuardNetworkPlan localPlan;
            const WindowsWireGuardNetworkPlan baseline;
            std::optional<NET_IFINDEX> automaticAddressIndex;
            for (const auto& row : *routes) {
                if (row.InterfaceLuid.Value != interfaceLuid) continue;
                const auto family = row.DestinationPrefix.Prefix.si_family;
                if (family != AF_INET && family != AF_INET6) return failed(11U, NO_ERROR, 1U);
                const auto addressFamily = family == AF_INET ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6;
                const WireGuardIpPrefix prefix{fromNativeAddress(row.DestinationPrefix.Prefix, addressFamily),
                    row.DestinationPrefix.PrefixLength};
                const SOCKADDR_INET zero{};
                if (row.NextHop.si_family != family && std::memcmp(&row.NextHop, &zero, sizeof(zero)) != 0)
                    return failed(11U, NO_ERROR, 2U);
                const auto nextHop = fromNativeAddress(row.NextHop, addressFamily);
                if (!addressMatches(row.NextHop, WireGuardIpAddress{.family = addressFamily}) &&
                    row.NextHop.si_family != AF_UNSPEC) return failed(11U, NO_ERROR, 3U);
                if (windowsManagedAwgNativeRouteAllowed(baseline, prefix, nextHop,
                        row.Metric, row.Protocol, row.Origin)) continue;
                if (xrayUdpStandby && ownedUserspaceLocalRoute(row, prefix, expected.userspaceEndpointLease))
                    continue;

                // An unconfigured adapter can acquire Windows link-local
                // addresses after it is up. Admit only their exact local
                // host/subnet/broadcast routes, from this same interface.
                if (!automaticAddressIndex) {
                    automaticAddressIndex = row.InterfaceIndex;
                    const auto addresses = nativeApi_->unicastSnapshot(interfaceLuid);
                    if (!addresses) return failed(11U, NO_ERROR, 4U);
                    for (const auto& address : *addresses) {
                        if (address.InterfaceLuid.Value != interfaceLuid || address.InterfaceIndex != row.InterfaceIndex ||
                            !address.InterfaceIndex || !address.ValidLifetime ||
                            (address.Address.si_family != AF_INET && address.Address.si_family != AF_INET6)) continue;
                        const auto addressType = address.Address.si_family == AF_INET
                            ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6;
                        const WireGuardIpPrefix local{fromNativeAddress(address.Address, addressType),
                            address.OnLinkPrefixLength};
                        if (windowsAutomaticLinkLocalAddress(local, address.PrefixOrigin))
                            localPlan.interfaceAddresses.push_back(local);
                    }
                }
                if (row.InterfaceIndex != *automaticAddressIndex ||
                    !windowsManagedAwgNativeRouteAllowed(localPlan, prefix, nextHop,
                        row.Metric, row.Protocol, row.Origin)) {
                    const auto kind = windowsManagedAwgRoutePrefixKind(localPlan, prefix);
                    return failed(11U, NO_ERROR, 5U | (static_cast<std::uint64_t>(kind) << 8U) |
                        (static_cast<std::uint64_t>(row.Protocol) << 16U) |
                        (static_cast<std::uint64_t>(row.Origin) << 24U));
                }
            }
        }
        // The policy separately observes the referenced lease's exact
        // transport guard and physical row; this LUID owns no endpoint row.
        if (expected.userspaceEndpointLease) return true;
        if (expected.physicalHostRoute) return true;
        return expected.viaPrimary ? !expected.underlayRoute
            : expected.underlayRoute && observeLanUnderlayRoute(*expected.underlayRoute);
    }
    // One identity-checked decision applies to this entire observation. A
    // family binding change during observation cannot produce mixed evidence.
    std::optional<bool> absentIpv6;
    const auto ipv6IsAbsent = [&](const bool requireAbsence = false) {
        if (!absentIpv6) absentIpv6 = ipv6Absent(interfaceLuid, requireAbsence);
        return *absentIpv6;
    };
    for (const auto& address : expected.interfaceAddresses) {
        auto row = addressRow(interfaceLuid, address);
        const auto result = nativeApi_->getAddress(&row);
        if (address.address.family == WireGuardAddressFamily::Ipv6 &&
            missingObject(result) && ipv6IsAbsent(true)) {
            continue;
        }
        if (result != NO_ERROR ||
            !addressMatches(row.Address, address.address) ||
            row.OnLinkPrefixLength != address.prefixLength ||
            row.SkipAsSource != (probeStandby ? TRUE : FALSE) ||
            row.DadState != IpDadStatePreferred) {
            return failed(3U, result,
                (static_cast<std::uint64_t>(row.DadState) & 0xffU) |
                (row.SkipAsSource ? 0x100U : 0U) |
                (row.OnLinkPrefixLength != address.prefixLength ? 0x200U : 0U) |
                (!addressMatches(row.Address, address.address) ? 0x400U : 0U));
        }
    }
    for (const auto family :
         {WireGuardAddressFamily::Ipv4,
          WireGuardAddressFamily::Ipv6}) {
        MIB_IPINTERFACE_ROW row{};
        InitializeIpInterfaceEntry(&row);
        row.Family = nativeFamily(family);
        row.InterfaceLuid.Value = interfaceLuid;
        const auto result = nativeApi_->getIpInterface(&row);
        if (family == WireGuardAddressFamily::Ipv6 &&
            missingObject(result) && ipv6IsAbsent(true)) {
            continue;
        }
        const bool probeUsesFamily = probeStandby && std::ranges::any_of(expected.interfaceAddresses,
            [family](const auto& address) { return address.address.family == family; });
        if (result != NO_ERROR || row.NlMtu != expected.mtu || (probeUsesFamily && !row.Connected)) {
            return failed(4U, result);
        }
    }
    for (const auto& route : expected.routes) {
        auto row = routeRow(interfaceLuid, route);
        if (expected.lanGateway) copyAddress(*expected.lanGateway, row.NextHop);
        const auto result = nativeApi_->getRoute(&row);
        const auto routePresence = [&](const bool present, const std::uint64_t reason) {
            if (route.prefixLength > 1U || expected.endpointOnly || (probeStandby && present)) return;
            const auto context = windowsRouteDiagnosticContext;
            if (!routePresenceReportDue({.interfaceLuid = interfaceLuid, .route = route,
                    .interfaceIndex = row.InterfaceIndex, .generation = context.generation,
                    .roleGeneration = context.roleGeneration}, present)) return;
            diagnostics::record(diagnostics::Event::RoutePresence, {
                {diagnostics::Field::Operation, 1U},
                {diagnostics::Field::RouteReason, reason},
                {diagnostics::Field::InterfaceLuid, interfaceLuid},
                {diagnostics::Field::InterfaceIndex, row.InterfaceIndex},
                {diagnostics::Field::Epoch, context.generation},
                {diagnostics::Field::RoleGeneration, context.roleGeneration},
                {diagnostics::Field::AddressFamily, route.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 6U},
                {diagnostics::Field::PrefixLength, route.prefixLength},
                {diagnostics::Field::SystemError, result},
                {diagnostics::Field::Success, present},
            });
        };
        if (route.address.family == WireGuardAddressFamily::Ipv6 &&
            missingObject(result) && ipv6IsAbsent(true)) {
            continue;
        }
        if (result != NO_ERROR ||
            !addressMatches(
                row.DestinationPrefix.Prefix,
                route.address) ||
            row.DestinationPrefix.PrefixLength !=
                route.prefixLength ||
             row.InterfaceLuid.Value != interfaceLuid) {
            routePresence(false, 1U); // missing/changed exact route key
            return failed(5U, result);
        }
        const WireGuardIpAddress zeroNextHop{
            .family = route.address.family,
        };
        if (!addressMatches(
                row.NextHop,
                expected.lanGateway.value_or(zeroNextHop)) ||
            row.Metric != (probeStandby ? WindowsStandbyProbeRouteMetric : WireGuardRouteMetric) ||
            row.Protocol != MIB_IPPROTO_NETMGMT ||
            !permanentRoute(row)) {
            routePresence(false, 2U); // route metadata/lifetime changed
            return failed(6U);
        }
        routePresence(true, 0U);
        if (probeStandby && requireRouteSafety && !standbyProbeRouteSafe(interfaceLuid, route.address.family)) return failed(8U);
    }
    if (probeStandby) {
        const auto dns = nativeApi_->readDnsForPlan(interfaceLuid, ipv6IsAbsent());
        return !expected.endpointOnly && !expected.userspaceEndpointLease && dns &&
            dns->dnsServers.empty() && dns->profileDnsServers.empty();
    }
    std::uint64_t routePreferenceFailure = 0U;
    if (expected.userspaceEndpointLease && !expected.lanOnly &&
        !userspacePayloadRoutesPreferred(interfaceLuid, expected, ipv6IsAbsent(), routePreferenceFailure))
        return failed(9U, NO_ERROR, routePreferenceFailure);
    if (expected.inverseMode) return true;
    if (expected.lanOnly) return expected.dnsServers.empty();
    const auto dns = nativeApi_->readDnsForPlan(interfaceLuid, ipv6IsAbsent());
    auto expectedDns = expected.dnsServers;
    canonicalizeDnsFamilies(expectedDns);
    if (std::ranges::any_of(expectedDns, [](const auto& server) {
            return server.family == WireGuardAddressFamily::Ipv6;
        }) && ipv6IsAbsent()) {
        std::erase_if(expectedDns, [](const auto& server) { return server.family == WireGuardAddressFamily::Ipv6; });
    }
    const bool matches = dns.has_value() &&
        dnsSnapshotBounded(*dns) &&
        sameDnsWithinFamilies(dns->dnsServers, expectedDns) &&
        sameDnsWithinFamilies(dns->profileDnsServers, expectedDns);
    if (!matches) {
        const WindowsWireGuardNetworkSnapshot expectedReadback{
            .dnsServers = expectedDns, .profileDnsServers = expectedDns};
        recordDnsReadback(dns ? &*dns : nullptr, expectedReadback, 5U, 0U, 0U);
    }
    return matches || failed(7U, NO_ERROR, dns.has_value() ?
        (!sameDnsWithinFamilies(dns->dnsServers, expectedDns) ? 1U : 0U) |
        (!sameDnsWithinFamilies(dns->profileDnsServers, expectedDns) ? 2U : 0U) : 4U);
}

bool WindowsWireGuardIpHelperApi::ipv6Absent(
    const std::uint64_t interfaceLuid, const bool requireAbsence) noexcept
{
    const auto observe = [&]() noexcept {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = interfaceLuid;
        const auto status = nativeApi_->getIfEntry(&row);
        if (status != NO_ERROR || row.InterfaceLuid.Value != interfaceLuid) return managedAwgFailure(3450U, status);
        std::array<std::uint8_t, 16U> guid{};
        std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
        const std::scoped_lock lock(familyObservationMutex_);
        const auto found = familyObservations_.find(interfaceLuid);
        if (found == familyObservations_.end()) return windowsIpv6FamilyAbsent(interfaceLuid, guid, *nativeApi_, true);
        auto& observation = found->second;
        if (observation.ipv6Absent && observation.interfaceGuid != guid) return false;
        if (!observation.ipv6Absent) {
            observation.interfaceGuid = guid;
            observation.ipv6Absent = windowsIpv6FamilyAbsent(interfaceLuid, guid, *nativeApi_, true);
        }
        return *observation.ipv6Absent;
    };
    return managedAwgAbsenceProbe(observe, requireAbsence);
}

void WindowsWireGuardIpHelperApi::beginPlanObservation(const std::uint64_t luid) noexcept
{
    try { const std::scoped_lock lock(familyObservationMutex_); ++familyObservations_[luid].depth; } catch (...) {}
}
void WindowsWireGuardIpHelperApi::endPlanObservation(const std::uint64_t luid) noexcept
{
    const std::scoped_lock lock(familyObservationMutex_);
    const auto found = familyObservations_.find(luid);
    if (found != familyObservations_.end() && --found->second.depth == 0U) familyObservations_.erase(found);
}

bool WindowsWireGuardIpHelperApi::writeMtu(
    const std::uint64_t interfaceLuid,
    const WireGuardAddressFamily family,
    const std::uint32_t mtu,
    const bool tolerateMissingInterface) noexcept
{
    if (interfaceLuid == 0U || !mtuInRange(family, mtu)) {
        return false;
    }
    MIB_IPINTERFACE_ROW row{};
    InitializeIpInterfaceEntry(&row);
    row.Family = nativeFamily(family);
    row.InterfaceLuid.Value = interfaceLuid;
    const auto getRc = nativeApi_->getIpInterface(&row);
    if (getRc != NO_ERROR) {
        if ((tolerateMissingInterface && deletionSucceeded(getRc)) ||
            (family == WireGuardAddressFamily::Ipv6 && missingObject(getRc) && ipv6Absent(interfaceLuid, true))) return true;
        return managedAwgFailure(3220U, getRc);
    }
    if (row.NlMtu == mtu) {
        return true;
    }
    row.NlMtu = mtu;
    if (family == WireGuardAddressFamily::Ipv4) {
        row.SitePrefixLength = 0U;
    }
    const auto setRc = nativeApi_->setIpInterface(&row);
    return setRc == NO_ERROR || managedAwgFailure(3221U, setRc);
}

} // namespace devour::agent

#endif
