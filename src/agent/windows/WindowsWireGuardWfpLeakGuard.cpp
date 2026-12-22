#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsWfpObservationReuse.h"
#include "agent/windows/WindowsSplitApplicationIdentity.h"
#include "agent/LocalAgentContract.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsApplicationDns.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsSplitPolicyDiagnostics.h"
#include "profile/OpenSslCrypto.h"
#include "agent/OpenVpnLanProfile.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>
#include <fwpmu.h>
#include <sddl.h>
#include <objbase.h>
#include <aclapi.h>
#include <shlobj.h>
#include "agent/windows/WindowsNativeDiagnosticAccumulator.h"
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cwchar>
#include <cstring>
#include <limits>
#include <iterator>
#include <map>
#include <new>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

inline constexpr std::uint8_t TcpProtocol = 6U;
inline constexpr std::uint8_t UdpProtocol = 17U;
inline constexpr std::uint16_t DhcpV4ClientPort = 68U;
inline constexpr std::uint16_t DhcpV4ServerPort = 67U;
inline constexpr std::uint16_t DhcpV6ClientPort = 546U;
inline constexpr std::uint16_t DhcpV6ServerPort = 547U;
inline constexpr std::uint16_t DnsPort = 53U;
// Requested weight only. BFE keeps sublayer weights unique: when another
// sublayer already holds this weight, FwpmSubLayerAdd0 succeeds and silently
// stores the nearest free weight instead (observed 0x6001 next to another
// product's 0x6000). Ownership checks must therefore never compare it.
inline constexpr std::uint16_t GuardSubLayerWeight = 0x6000U;
inline constexpr std::size_t MaximumNativeGuardConditions = 10U;
[[nodiscard]] bool isRegisteredManagedAwgDynamicFilter(const FWPM_FILTER0&) noexcept;
[[nodiscard]] bool isRegisteredCoexistenceDynamicFilter(const FWPM_FILTER0&,
    bool publicIpv6BlockOnly = false) noexcept;

constexpr WireGuardIpPrefix PublicIpv6Prefix{{WireGuardAddressFamily::Ipv6, {0x20U}}, 3U};
inline constexpr std::size_t LegacyGuardTagBytes =
    WindowsWfpGuardLegacyOwnershipTagBytes;
inline constexpr std::size_t GuardTagBytes =
    WindowsWfpGuardMaximumOwnershipTagBytes;

[[nodiscard]] bool awgNativeFailure(const std::uint32_t step, const DWORD status = ERROR_SUCCESS) noexcept
{
    return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status);
}

[[nodiscard]] DWORD awgCheckedResult(const std::uint32_t step, const DWORD status) noexcept
{
    if (status != ERROR_SUCCESS) (void)awgNativeFailure(step, status);
    return status;
}

class AwgOptionalDiagnosticProbe final {
public:
    AwgOptionalDiagnosticProbe() noexcept : before_(windowsManagedAwgDiagnosticDetail()) {}
    ~AwgOptionalDiagnosticProbe() { managedAwgDiagnostic::detail = before_; }
private:
    WindowsManagedAwgDiagnosticDetail before_;
};

inline constexpr GUID GuardProviderKey{
    0xee01ca65,
    0xc18f,
    0x466e,
    {0x8b, 0xd5, 0x68, 0x55, 0x46, 0x97, 0xa0, 0x36}};
inline constexpr GUID GuardSubLayerKey{
    0x0cef9644,
    0x2f6e,
    0x4384,
    {0x83, 0x7a, 0xb6, 0x50, 0xe5, 0xd6, 0xe7, 0x9c}};

inline constexpr std::array<GUID, 10> GuardFilterKeys{{
    {0x6877c9a3,
     0xc865,
     0x49c2,
     {0xa4, 0xb6, 0x52, 0xbc, 0x1e, 0xd1, 0x25, 0xd0}},
    {0x33049c10,
     0xe639,
     0x4fb4,
     {0x92, 0x8d, 0x86, 0xcf, 0x96, 0x02, 0xd4, 0x47}},
    {0x88459976,
     0x11d3,
     0x48ce,
     {0xa1, 0xab, 0xc5, 0xb6, 0xa9, 0x88, 0x54, 0x46}},
    {0x19baa91d,
     0x0a9d,
     0x48b9,
     {0xa3, 0x43, 0x19, 0x04, 0x5e, 0xce, 0xd0, 0x69}},
    {0xdf69e44c,
     0x7132,
     0x4166,
     {0xaf, 0x20, 0x20, 0x74, 0x2d, 0x80, 0x5a, 0xa6}},
    {0xd39eb786,
     0x269b,
     0x4745,
     {0x9b, 0x13, 0x4a, 0x18, 0xf6, 0xec, 0x05, 0x43}},
    {0x8f26665d,
     0x7ef5,
     0x474e,
     {0x9b, 0xbc, 0x8f, 0x97, 0x12, 0x41, 0x34, 0x8d}},
    {0x7ff052eb,
     0x43de,
     0x4fe9,
     {0xa0, 0x1f, 0xdf, 0xd0, 0x79, 0xa5, 0xb7, 0xa3}},
    {0x89a3f311,
     0x7940,
     0x4562,
     {0x99, 0xd3, 0x51, 0x06, 0x77, 0x6a, 0xe5, 0x1e}},
    {0x16e3c1fe,
     0xb716,
     0x4530,
     {0x89, 0xa3, 0x1e, 0xf0, 0xd5, 0xc6, 0x3a, 0x25}},
}};

inline constexpr std::array<std::uint8_t, 8>
    ProviderMarker{{'R', 'B', 'W', 'G', 'P', 1U, 0U, 0U}};
inline constexpr std::array<std::uint8_t, 8>
    SubLayerMarker{{'R', 'B', 'W', 'G', 'S', 1U, 0U, 0U}};
// Transition objects have random keys, so this marker alone identifies them
// during sweeps. It must differ from every other product built from this
// tree; a shared marker lets one product's sweep delete another's barrier.
inline constexpr std::array<std::uint8_t, 8>
    TransitionMarker{{'D', 'V', 'W', 'G', 'T', 'R', 0U, 1U}};

enum class WindowsWfpGuardDiagnosticOperation : std::uint64_t {
    DeleteFilter = 101U,
    AddFilter = 102U,
    AddProvider = 103U,
    AddSubLayer = 104U,
    DeleteSubLayer = 105U,
    DeleteProvider = 106U,
    ForeignVpnCoexistence = 107U,
};

void recordWfpGuardFailure(
    const WindowsWfpGuardDiagnosticOperation operation,
    const DWORD result,
    const WindowsForeignVpnInventoryDetail& detail = {}) noexcept
{
    if (result == ERROR_SUCCESS) {
        return;
    }
    if (operation != WindowsWfpGuardDiagnosticOperation::ForeignVpnCoexistence)
        (void)awgNativeFailure(2000U + static_cast<std::uint32_t>(operation), result);
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, static_cast<std::uint64_t>(operation)},
        {diagnostics::Field::GuardError, static_cast<std::uint64_t>(result)},
        {diagnostics::Field::NativeSubstep, detail.substep},
        {diagnostics::Field::InterfaceLuid, detail.interfaceLuid},
        {diagnostics::Field::InterfaceIndex, detail.interfaceIndex},
        {diagnostics::Field::Count, detail.interfaceType},
        {diagnostics::Field::ApiError, detail.proofStep},
        {diagnostics::Field::SystemError, detail.proofStatus},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
    });
}

[[nodiscard]] bool sameGuid(
    const GUID& first,
    const GUID& second) noexcept
{
    return std::memcmp(&first, &second, sizeof(GUID)) == 0;
}

[[nodiscard]] WindowsWfpGuardFilterIdentity filterIdentity(
    const GUID& key) noexcept
{
    WindowsWfpGuardFilterIdentity identity{};
    static_assert(sizeof(key) == identity.size());
    std::memcpy(identity.data(), &key, identity.size());
    return identity;
}

[[nodiscard]] GUID filterKey(
    const WindowsWfpGuardFilterIdentity& identity) noexcept
{
    GUID key{};
    static_assert(sizeof(key) == identity.size());
    std::memcpy(&key, identity.data(), identity.size());
    return key;
}

[[nodiscard]] std::size_t roleIndex(
    const WindowsWfpGuardFilterRole role) noexcept
{
    return static_cast<std::size_t>(role);
}

// Durable identity of one filter object.
//
// Global-scope roles keep their fixed key. Tunnel-scoped roles derive one key
// per interface by keeping the role-distinguishing tail and encoding the LUID
// in the leading fields. Distinct (role, LUID) pairs therefore always produce
// distinct GUIDs, which is what lets two tunnels hold their own filters at the
// same time instead of overwriting each other.
//
// Derivation is deterministic on purpose: after a crash the agent can find the
// filters it left behind without consulting anything it may have failed to
// write. It still cannot tell whether they SHOULD be there — that is the
// journal's job, not the key's.
[[nodiscard]] GUID filterKey(
    const WindowsWfpGuardFilterRole role,
    const std::uint64_t scopeLuid) noexcept
{
    GUID key = GuardFilterKeys[roleIndex(role)];
    if (windowsWfpGuardRoleScope(role) ==
        WindowsWfpGuardFilterScope::Global) {
        return key;
    }

    key.Data1 = static_cast<unsigned long>(
        scopeLuid & 0xffffffffULL);
    key.Data2 = static_cast<unsigned short>(
        (scopeLuid >> 32U) & 0xffffULL);
    key.Data3 = static_cast<unsigned short>(
        (scopeLuid >> 48U) & 0xffffULL);
    return key;
}

[[nodiscard]] const wchar_t* filterName(
    const WindowsWfpGuardFilterRole role) noexcept
{
    switch (role) {
    case WindowsWfpGuardFilterRole::TunnelIpv4:
        return L"Devour tunnel permit IPv4";
    case WindowsWfpGuardFilterRole::TunnelIpv6:
        return L"Devour tunnel permit IPv6";
    case WindowsWfpGuardFilterRole::EndpointIpv4:
        return L"Devour endpoint permit IPv4";
    case WindowsWfpGuardFilterRole::EndpointIpv6:
        return L"Devour endpoint permit IPv6";
    case WindowsWfpGuardFilterRole::LoopbackIpv4:
        return L"Devour loopback permit IPv4";
    case WindowsWfpGuardFilterRole::LoopbackIpv6:
        return L"Devour loopback permit IPv6";
    case WindowsWfpGuardFilterRole::DhcpIpv4:
        return L"Devour DHCP permit IPv4";
    case WindowsWfpGuardFilterRole::DhcpIpv6:
        return L"Devour DHCP permit IPv6";
    case WindowsWfpGuardFilterRole::BlockIpv4:
        return L"Devour leak block IPv4";
    case WindowsWfpGuardFilterRole::BlockIpv6:
        return L"Devour leak block IPv6";
    case WindowsWfpGuardFilterRole::LanTunnelIpv4:
        return L"Devour LAN prefix tunnel permit IPv4";
    case WindowsWfpGuardFilterRole::LanEndpointIpv4:
        return L"Devour LAN endpoint permit IPv4";
    case WindowsWfpGuardFilterRole::LanEndpointIpv6:
        return L"Devour LAN endpoint permit IPv6";
    case WindowsWfpGuardFilterRole::LanBlockIpv4:
        return L"Devour persistent LAN prefix block IPv4";
    case WindowsWfpGuardFilterRole::BypassPermitIpv4:
        return L"Devour split tunnel bypass permit IPv4";
    case WindowsWfpGuardFilterRole::BypassDnsBlockIpv4:
        return L"Devour split tunnel bypass DNS block IPv4";
    case WindowsWfpGuardFilterRole::InverseBlockIpv4:
    case WindowsWfpGuardFilterRole::InverseBlockIpv6:
        return L"Devour inverse split selected destination block";
    case WindowsWfpGuardFilterRole::InverseTunnelIpv4:
    case WindowsWfpGuardFilterRole::InverseTunnelIpv6:
        return L"Devour inverse split selected destination tunnel permit";
    case WindowsWfpGuardFilterRole::ApplicationBlockIpv4:
    case WindowsWfpGuardFilterRole::ApplicationBlockIpv6:
        return L"Devour selected application block";
    case WindowsWfpGuardFilterRole::ApplicationTunnelIpv4:
    case WindowsWfpGuardFilterRole::ApplicationTunnelIpv6:
        return L"Devour selected application tunnel permit";
    case WindowsWfpGuardFilterRole::ApplicationBypassIpv4:
    case WindowsWfpGuardFilterRole::ApplicationBypassIpv6:
        return L"Devour selected application bypass permit";
    case WindowsWfpGuardFilterRole::ApplicationComplementBlockIpv4:
    case WindowsWfpGuardFilterRole::ApplicationComplementBlockIpv6:
        return L"Devour application bypass complement block";
    case WindowsWfpGuardFilterRole::ApplicationLoopbackIpv4:
    case WindowsWfpGuardFilterRole::ApplicationLoopbackIpv6:
    case WindowsWfpGuardFilterRole::ApplicationDhcpIpv4:
    case WindowsWfpGuardFilterRole::ApplicationDhcpIpv6:
        return L"Devour application policy local control permit";
    case WindowsWfpGuardFilterRole::RoutingDirectIpv4:
    case WindowsWfpGuardFilterRole::RoutingDirectResponseIpv4:
        return L"Devour routing rule underlay permit";
    case WindowsWfpGuardFilterRole::RoutingDirectDnsBlockIpv4:
        return L"Devour routing rule underlay DNS block";
    case WindowsWfpGuardFilterRole::RoutingProxyBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyBlockIpv6:
        return L"Devour routing rule proxy escape block";
    case WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv6:
    case WindowsWfpGuardFilterRole::RoutingProxyResponseIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyResponseIpv6:
        return L"Devour routing rule proxy tunnel permit";
    case WindowsWfpGuardFilterRole::RoutingBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingBlockIpv6:
        return L"Devour routing rule destination block";
    case WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv6:
        return L"Devour routing rule fallback block";
    }
    return L"Devour leak guard";
}

[[nodiscard]] bool isLanRole(const WindowsWfpGuardFilterRole role) noexcept
{
    return role >= WindowsWfpGuardFilterRole::LanTunnelIpv4 &&
        role <= WindowsWfpGuardFilterRole::LanBlockIpv4;
}

[[nodiscard]] bool isBypassRole(const WindowsWfpGuardFilterRole role) noexcept
{
    return role == WindowsWfpGuardFilterRole::BypassPermitIpv4 ||
        role == WindowsWfpGuardFilterRole::BypassDnsBlockIpv4;
}

[[nodiscard]] bool isInverseRole(const WindowsWfpGuardFilterRole role) noexcept
{
    return role >= WindowsWfpGuardFilterRole::InverseBlockIpv4 &&
        role <= WindowsWfpGuardFilterRole::InverseTunnelIpv6;
}

[[nodiscard]] bool isApplicationRole(const WindowsWfpGuardFilterRole role) noexcept
{
    return role >= WindowsWfpGuardFilterRole::ApplicationBlockIpv4 &&
        role <= WindowsWfpGuardFilterRole::ApplicationDhcpIpv6;
}

[[nodiscard]] bool isRetainedSplitRole(const WindowsWfpGuardFilterRole role) noexcept
{ return isInverseRole(role) || isApplicationRole(role); }

[[nodiscard]] bool isRoutingRuleRole(const WindowsWfpGuardFilterRole role) noexcept
{
    return role >= WindowsWfpGuardFilterRole::RoutingDirectIpv4 &&
        role <= WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv6;
}

[[nodiscard]] bool isRoutingRuleDestinationBlock(const WindowsWfpGuardFilterRole role) noexcept
{
    return role == WindowsWfpGuardFilterRole::RoutingBlockIpv4 || role == WindowsWfpGuardFilterRole::RoutingBlockIpv6;
}

[[nodiscard]] std::uint8_t routingRuleBlockProtocol(const WindowsWfpGuardFilter& filter) noexcept
{
    if (isRoutingRuleDestinationBlock(filter.role)) {
        for (const auto& condition : filter.conditions)
            if (condition.kind == WindowsWfpGuardConditionKind::IpProtocol)
                return static_cast<std::uint8_t>(condition.integerValue);
    }
    return 0U;
}

[[nodiscard]] bool isRoutingRulePermit(const WindowsWfpGuardFilterRole role) noexcept
{
    return role == WindowsWfpGuardFilterRole::RoutingDirectIpv4 ||
        role == WindowsWfpGuardFilterRole::RoutingDirectResponseIpv4 ||
        (role >= WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv4 &&
            role <= WindowsWfpGuardFilterRole::RoutingProxyResponseIpv6);
}

[[nodiscard]] bool hasRoutingRules(const std::span<const WindowsWfpGuardTunnel> tunnels) noexcept
{
    return std::ranges::any_of(tunnels, &WindowsWfpGuardTunnel::routingRulesActive);
}

[[nodiscard]] std::span<const std::uint8_t> filterApplication(const WindowsWfpGuardFilter& filter) noexcept
{
    for (const auto& condition : filter.conditions)
        if (condition.kind == WindowsWfpGuardConditionKind::ApplicationId) return condition.applicationId;
    return {};
}

// Roles whose identity carries a network prefix: one filter per prefix.
[[nodiscard]] bool isPrefixKeyedRole(const WindowsWfpGuardFilterRole role) noexcept
{
    return isLanRole(role) || isBypassRole(role) || isInverseRole(role) || isRoutingRuleRole(role);
}

[[nodiscard]] GUID filterKey(const WindowsWfpGuardFilter& filter) noexcept
{
    if (isApplicationRole(filter.role)) {
        std::string tuple("Devour application policy");
        tuple.push_back(static_cast<char>(filter.role));
        tuple.push_back(static_cast<char>(filter.family));
        for (std::size_t i = 0U; i < 8U; ++i)
            tuple.push_back(static_cast<char>(filter.scopeLuid >> (i * 8U)));
        const auto application = filterApplication(filter);
        tuple.append(reinterpret_cast<const char*>(application.data()), application.size());
        GUID key{};
        if (const auto digest = profile::sha256(tuple)) std::memcpy(&key, digest->data(), sizeof(key));
        return key;
    }
    if (isInverseRole(filter.role) || isRoutingRuleRole(filter.role)) {
        // IPv6 prefixes do not fit the historical bijective IPv4 key. The
        // complete tuple is authenticated by readback; the key uses SHA-256.
        std::array<std::uint8_t, 29U> tuple{};
        tuple[0] = isInverseRole(filter.role) ? 'I' : 'R';
        tuple[1] = static_cast<std::uint8_t>(filter.role);
        tuple[2] = static_cast<std::uint8_t>(filter.family);
        for (std::size_t i = 0U; i < 8U; ++i)
            tuple[4U + i] = static_cast<std::uint8_t>(filter.scopeLuid >> (i * 8U));
        if (filter.lanPrefix) {
            tuple[3] = filter.lanPrefix->prefixLength;
            std::copy(filter.lanPrefix->address.bytes.begin(),
                filter.lanPrefix->address.bytes.end(), tuple.begin() + 12);
        }
        // Keep existing Any identities and distinguish same-prefix TCP and UDP blocks.
        tuple.back() = routingRuleBlockProtocol(filter);
        const auto digest = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(tuple.data()), tuple.size() - (tuple.back() == 0U ? 1U : 0U)));
        GUID key{};
        if (digest) std::memcpy(&key, digest->data(), sizeof(key));
        return key;
    }
    if (!isPrefixKeyedRole(filter.role)) {
        return filterKey(filter.role, filter.scopeLuid);
    }
    // Bijective prefix identity: LUID(64) + marker(16) + role(8) +
    // prefix length(8) + IPv4 network(32). Legacy role tails are unchanged.
    GUID key{};
    key.Data1 = static_cast<ULONG>(filter.scopeLuid);
    key.Data2 = static_cast<USHORT>(filter.scopeLuid >> 32U);
    key.Data3 = static_cast<USHORT>(filter.scopeLuid >> 48U);
    key.Data4[0] = isBypassRole(filter.role) ? 'B' : 'L';
    key.Data4[1] = isBypassRole(filter.role) ? 'P' : 'N';
    key.Data4[2] = static_cast<UINT8>(filter.role);
    if (filter.lanPrefix) {
        key.Data4[3] = filter.lanPrefix->prefixLength;
        std::copy_n(filter.lanPrefix->address.bytes.begin(), 4U, key.Data4 + 4);
    }
    return key;
}

[[nodiscard]] bool isCanonicalAddress(
    const WireGuardIpAddress& address) noexcept
{
    if (address.family == WireGuardAddressFamily::Ipv4) {
        const bool nonZero = std::any_of(
            address.bytes.begin(),
            address.bytes.begin() + 4,
            [](const std::uint8_t value) {
                return value != 0U;
            });
        const bool trailingZero = std::all_of(
            address.bytes.begin() + 4,
            address.bytes.end(),
            [](const std::uint8_t value) {
                return value == 0U;
            });
        return nonZero && trailingZero;
    }

    if (address.family != WireGuardAddressFamily::Ipv6) {
        return false;
    }

    return std::any_of(
        address.bytes.begin(),
        address.bytes.end(),
        [](const std::uint8_t value) {
            return value != 0U;
        });
}

[[nodiscard]] WindowsWfpGuardCondition interfaceCondition(
    const std::uint64_t interfaceLuid) noexcept
{
    return {
        .kind = WindowsWfpGuardConditionKind::NextHopInterface,
        .integerValue = interfaceLuid,
    };
}

// The tunnel permit's interface test, as the official WireGuard client does
// it: by the interface of the connection's local address.
[[nodiscard]] WindowsWfpGuardCondition localInterfaceCondition(
    const std::uint64_t interfaceLuid) noexcept
{
    return {
        .kind = WindowsWfpGuardConditionKind::LocalInterface,
        .integerValue = interfaceLuid,
    };
}

// Loopback by the stack's own verdict, not by 127/8 or ::1: a connection to
// one of this machine's own addresses (how local proxies such as an
// antivirus's web filter are reached) is loopback too.
[[nodiscard]] WindowsWfpGuardCondition loopbackCondition() noexcept
{
    return {
        .kind = WindowsWfpGuardConditionKind::Flags,
        .integerValue = FWP_CONDITION_FLAG_IS_LOOPBACK,
    };
}

[[nodiscard]] WindowsWfpGuardCondition addressCondition(
    const WireGuardIpAddress& address,
    const std::uint8_t prefixLength)
{
    return {
        .kind = WindowsWfpGuardConditionKind::RemoteAddress,
        .addressPrefix = WireGuardIpPrefix{
            .address = address,
            .prefixLength = prefixLength,
        },
    };
}

[[nodiscard]] WindowsWfpGuardCondition integerCondition(
    const WindowsWfpGuardConditionKind kind,
    const std::uint64_t value) noexcept
{
    return {
        .kind = kind,
        .integerValue = value,
    };
}

[[nodiscard]] WindowsWfpGuardFilter makeFilter(
    const WindowsWfpGuardFilterRole role,
    const WireGuardAddressFamily family,
    const WindowsWfpGuardAction action,
    const std::uint8_t weight,
    const bool persistent,
    const std::uint64_t scopeLuid,
    std::vector<WindowsWfpGuardCondition> conditions,
    std::optional<WireGuardIpPrefix> lanPrefix = std::nullopt)
{
    return {
        .role = role,
        .family = family,
        .action = action,
        .weight = weight,
        .persistent = persistent,
        .scopeLuid = scopeLuid,
        .conditions = std::move(conditions),
        .lanPrefix = std::move(lanPrefix),
    };
}

void appendDynamicInterfacePermitPair(std::vector<WindowsWfpGuardFilter>& filters,
    WindowsWfpGuardFilter outbound)
{
    auto response = outbound;
    for (auto& condition : response.conditions)
        if (condition.kind == WindowsWfpGuardConditionKind::NextHopInterface) {
            condition.kind = WindowsWfpGuardConditionKind::NextHopInterfaceEmpty;
            condition.integerValue = 0U;
        }
    if (!std::ranges::any_of(response.conditions, [](const auto& condition) {
            return condition.kind == WindowsWfpGuardConditionKind::LocalInterface;
        })) response.conditions.push_back(localInterfaceCondition(outbound.scopeLuid));
    response.conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::ArrivalInterface,
        outbound.scopeLuid));
    response.conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::Flags,
        FWP_CONDITION_FLAG_IS_REAUTHORIZE));
    // AUTH_CONNECT has no DIRECTION filtering condition. Microsoft documents
    // this supported inbound-response shape: valid arrival + empty next hop
    // during reauthorization. No ordinary outbound interface test is removed.
    filters.push_back(std::move(outbound));
    filters.push_back(std::move(response));
}

[[nodiscard]] std::vector<std::uint8_t> localSystemWfpMatchDescriptor()
{
    PSECURITY_DESCRIPTOR rawIdentity = nullptr;
    ULONG identityBytes = 0U;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;CC;;;SY)",
            SDDL_REVISION_1, &rawIdentity, &identityBytes) || !rawIdentity || !identityBytes) return {};
    const std::unique_ptr<void, decltype(&LocalFree)> identity(rawIdentity, &LocalFree);
    const auto* bytes = static_cast<const std::uint8_t*>(identity.get());
    return {bytes, bytes + identityBytes};
}

void writeUint64(
    std::span<std::uint8_t, GuardTagBytes> target,
    const std::size_t offset,
    const std::uint64_t value) noexcept
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        target[offset + index] = static_cast<std::uint8_t>(
            value >> (index * 8U));
    }
}

// Ownership and recovery metadata carried on every filter. Schema 2 adds the
// scope byte, because a recovering agent must be able to tell a global block
// apart from one tunnel's permit before it decides what to delete.
inline constexpr std::uint8_t GuardTagSchemaVersion = 2U;

[[nodiscard]] std::array<std::uint8_t, GuardTagBytes>
makeGuardTag(
    const WindowsWfpGuardFilter& filter,
    const WireGuardEndpoint& endpoint) noexcept
{
    return windowsWfpGuardOwnershipTagBuffer(filter, endpoint);
}

[[nodiscard]] bool hasOwnedTag(
    const FWP_BYTE_BLOB& data) noexcept
{
    if ((data.size != LegacyGuardTagBytes && data.size != GuardTagBytes &&
         data.size != WindowsWfpGuardOwnershipTagBytes) ||
        data.data == nullptr) {
        return false;
    }

    return windowsWfpGuardOwnsTag(
        std::span<const std::uint8_t>(data.data, data.size));
}

[[nodiscard]] bool sameBlob(
    const FWP_BYTE_BLOB& value,
    const std::span<const std::uint8_t> expected)
    noexcept
{
    return value.size == expected.size() &&
        (expected.empty() ||
         (value.data != nullptr &&
          std::memcmp(
              value.data,
              expected.data(),
              expected.size()) == 0));
}

class EngineHandle {
public:
    EngineHandle() = default;
    EngineHandle(const EngineHandle&) = delete;
    EngineHandle& operator=(const EngineHandle&) = delete;

    ~EngineHandle()
    {
        if (value_ != nullptr) {
            (void)FwpmEngineClose0(value_);
        }
    }

    [[nodiscard]] bool open(const bool dynamic = false, const DWORD transactionWaitMilliseconds = 0U) noexcept
    {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpEngineOpen);
        if (value_ != nullptr) return true;
        FWPM_SESSION0 session{};
        session.flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0U;
        session.txnWaitTimeoutInMSec = transactionWaitMilliseconds;
        const DWORD result = FwpmEngineOpen0(
                   nullptr,
                   RPC_C_AUTHN_WINNT,
                   nullptr,
                   &session,
                   &value_);
        status_ = result;
        return result == ERROR_SUCCESS || awgNativeFailure(2000U, result);
    }

    [[nodiscard]] bool close() noexcept
    {
        if (value_ == nullptr) return true;
        const DWORD result = FwpmEngineClose0(value_);
        status_ = result;
        if (result != ERROR_SUCCESS) return awgNativeFailure(2001U, result);
        value_ = nullptr;
        return true;
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return value_;
    }
    [[nodiscard]] DWORD status() const noexcept { return status_; }

private:
    HANDLE value_{nullptr};
    DWORD status_{ERROR_SUCCESS};
};

class Transaction {
public:
    explicit Transaction(const HANDLE engine) noexcept
        : engine_(engine)
    {
    }

    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    ~Transaction()
    {
        if (active_) {
            (void)FwpmTransactionAbort0(engine_);
        }
    }

    [[nodiscard]] bool begin() noexcept
    {
        const DWORD result = FwpmTransactionBegin0(engine_, 0U);
        active_ = result == ERROR_SUCCESS;
        return active_ || awgNativeFailure(2003U, result);
    }

    [[nodiscard]] bool commit() noexcept
    {
        if (!active_) return awgNativeFailure(2004U);
        const DWORD result = FwpmTransactionCommit0(engine_);
        if (result != ERROR_SUCCESS) return awgNativeFailure(2004U, result);
        active_ = false;
        return true;
    }

    [[nodiscard]] DWORD abort() noexcept
    {
        if (!active_) return ERROR_SUCCESS;
        const DWORD result = FwpmTransactionAbort0(engine_);
        if (result == ERROR_SUCCESS) active_ = false;
        else (void)awgNativeFailure(2005U, result);
        return result;
    }

private:
    HANDLE engine_{nullptr};
    bool active_{false};
};

class SecurityDescriptor {
public:
    SecurityDescriptor() = default;
    SecurityDescriptor(const SecurityDescriptor&) = delete;
    SecurityDescriptor& operator=(
        const SecurityDescriptor&) = delete;

    ~SecurityDescriptor()
    {
        if (value_ != nullptr) {
            (void)LocalFree(value_);
        }
    }

    [[nodiscard]] bool create(const std::uint32_t diagnosticStep = 2002U) noexcept
    {
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                   L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)",
                   SDDL_REVISION_1,
                   &value_,
                   nullptr) != FALSE) return true;
        const DWORD status = GetLastError();
        return awgNativeFailure(diagnosticStep, status);
    }

    [[nodiscard]] PSECURITY_DESCRIPTOR get() const noexcept
    {
        return value_;
    }

private:
    PSECURITY_DESCRIPTOR value_{nullptr};
};

template <typename T>
class FwpmOwnedMemory {
public:
    FwpmOwnedMemory() = default;
    FwpmOwnedMemory(const FwpmOwnedMemory&) = delete;
    FwpmOwnedMemory& operator=(const FwpmOwnedMemory&) = delete;

    ~FwpmOwnedMemory()
    {
        reset();
    }

    [[nodiscard]] T** output() noexcept
    {
        reset();
        return &value_;
    }

    [[nodiscard]] T* get() const noexcept
    {
        return value_;
    }

private:
    void reset() noexcept
    {
        if (value_ != nullptr) {
            void* memory = value_;
            detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
                diagnostics::SpanPhase::WfpMemoryFree,[&]{FwpmFreeMemory0(&memory);});
            value_ = nullptr;
        }
    }

    T* value_{nullptr};
};

[[nodiscard]] DWORD ignoredMissingFilter(
    const DWORD result) noexcept
{
    return result == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)
        ? ERROR_SUCCESS
        : result;
}

[[nodiscard]] DWORD ignoredMissingSubLayer(
    const DWORD result) noexcept
{
    return result == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)
        ? ERROR_SUCCESS
        : result;
}

[[nodiscard]] DWORD ignoredMissingProvider(
    const DWORD result) noexcept
{
    return result == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)
        ? ERROR_SUCCESS
        : result;
}

[[nodiscard]] bool providerIsOwned(
    const HANDLE engine) noexcept
{
    FwpmOwnedMemory<FWPM_PROVIDER0> provider;
    const DWORD result = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
        diagnostics::SpanPhase::WfpProviderLookup,[&]{return FwpmProviderGetByKey0(
            engine,
            &GuardProviderKey,
            provider.output());});
    if (result ==
        static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) {
        return true;
    }
    if (result != ERROR_SUCCESS) return awgNativeFailure(2010U, result);
    return (provider.get() != nullptr &&
        sameBlob(
            provider.get()->providerData,
            ProviderMarker)) || awgNativeFailure(2011U);
}

[[nodiscard]] bool subLayerIsOwned(
    const HANDLE engine) noexcept
{
    FwpmOwnedMemory<FWPM_SUBLAYER0> subLayer;
    const DWORD result = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
        diagnostics::SpanPhase::WfpSubLayerLookup,[&]{return FwpmSubLayerGetByKey0(
            engine,
            &GuardSubLayerKey,
            subLayer.output());});
    if (result ==
        static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)) {
        return true;
    }
    if (result != ERROR_SUCCESS) return awgNativeFailure(2012U, result);
    return (subLayer.get() != nullptr &&
        subLayer.get()->providerKey != nullptr &&
        sameGuid(
            *subLayer.get()->providerKey,
            GuardProviderKey) &&
        sameBlob(
            subLayer.get()->providerData,
            SubLayerMarker)) || awgNativeFailure(2013U);
}

[[nodiscard]] WindowsWfpOwnedPolicySnapshot ownedPolicyBoundarySnapshot(
    const HANDLE engine) noexcept
{
    WindowsWfpOwnedPolicySnapshot snapshot;

    FwpmOwnedMemory<FWPM_PROVIDER0> provider;
    const DWORD providerResult = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
        diagnostics::SpanPhase::WfpProviderLookup,[&]{return FwpmProviderGetByKey0(
            engine,
            &GuardProviderKey,
            provider.output());});
    if (providerResult != ERROR_SUCCESS && providerResult != static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND))
        (void)awgNativeFailure(2010U, providerResult);
    if (providerResult == ERROR_SUCCESS && provider.get() != nullptr) {
        snapshot.providerPresent = true;
        snapshot.providerMarkerMatches =
            sameBlob(provider.get()->providerData, ProviderMarker);
    }

    FwpmOwnedMemory<FWPM_SUBLAYER0> subLayer;
    const DWORD subLayerResult = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
        diagnostics::SpanPhase::WfpSubLayerLookup,[&]{return FwpmSubLayerGetByKey0(
            engine,
            &GuardSubLayerKey,
            subLayer.output());});
    if (subLayerResult != ERROR_SUCCESS && subLayerResult != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND))
        (void)awgNativeFailure(2012U, subLayerResult);
    if (subLayerResult == ERROR_SUCCESS && subLayer.get() != nullptr) {
        snapshot.subLayerPresent = true;
        snapshot.subLayerProviderKeyMatches =
            subLayer.get()->providerKey != nullptr &&
            sameGuid(*subLayer.get()->providerKey, GuardProviderKey);
        snapshot.subLayerMarkerMatches =
            sameBlob(subLayer.get()->providerData, SubLayerMarker);
    }

    return snapshot;
}

[[nodiscard]] bool filterIsSafeOwnedPolicy(
    const WindowsWfpOwnedPolicySnapshot& boundary,
    const FWPM_FILTER0& filter) noexcept
{
    WindowsWfpOwnedPolicySnapshot snapshot = boundary;
    try {
        snapshot.filters.push_back(
            WindowsWfpOwnedPolicyFilterSnapshot{
                .providerKeyMatches =
                    filter.providerKey != nullptr &&
                    sameGuid(*filter.providerKey, GuardProviderKey),
                .subLayerKeyMatches =
                    sameGuid(filter.subLayerKey, GuardSubLayerKey),
                .ownershipTagMatches = hasOwnedTag(filter.providerData),
                .disabled =
                    (filter.flags & FWPM_FILTER_FLAG_DISABLED) != 0U,
                .bootTime =
                    (filter.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0U,
                .permitAction = filter.action.type == FWP_ACTION_PERMIT,
                .blockAction = filter.action.type == FWP_ACTION_BLOCK,
            });
    } catch (...) {
        return false;
    }
    return windowsWfpOwnedPolicySnapshotIsSafeToRemove(snapshot);
}

[[nodiscard]] std::optional<WindowsWfpOwnedPolicyFilterSnapshot>
readOwnedFilterSnapshot(const HANDLE engine, const GUID& key) noexcept
{
    FwpmOwnedMemory<FWPM_FILTER0> actual;
    if (awgCheckedResult(2018U, FwpmFilterGetByKey0(engine, &key, actual.output())) != ERROR_SUCCESS ||
        actual.get() == nullptr) {
        return std::nullopt;
    }
    return WindowsWfpOwnedPolicyFilterSnapshot{
        .providerKeyMatches =
            actual.get()->providerKey != nullptr &&
            sameGuid(*actual.get()->providerKey, GuardProviderKey),
        .subLayerKeyMatches =
            sameGuid(actual.get()->subLayerKey, GuardSubLayerKey),
        .ownershipTagMatches = hasOwnedTag(actual.get()->providerData),
        .disabled =
            (actual.get()->flags & FWPM_FILTER_FLAG_DISABLED) != 0U,
        .bootTime =
            (actual.get()->flags & FWPM_FILTER_FLAG_BOOTTIME) != 0U,
        .permitAction = actual.get()->action.type == FWP_ACTION_PERMIT,
        .blockAction = actual.get()->action.type == FWP_ACTION_BLOCK,
    };
}

[[nodiscard]] UINT32 filterEnumerationFlags() noexcept
{
    const auto options = windowsWfpGuardFilterEnumerationOptions();
    UINT32 flags = 0U;
    if (options.includeBootTime) {
        flags |= FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;
    }
    if (options.includeDisabled) {
        flags |= FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
    }
    return flags;
}

class FilterEnumHandle {
public:
    explicit FilterEnumHandle(const HANDLE engine) noexcept
        : engine_(engine)
    {
    }

    FilterEnumHandle(const FilterEnumHandle&) = delete;
    FilterEnumHandle& operator=(const FilterEnumHandle&) = delete;

    ~FilterEnumHandle()
    {
        if (value_ != nullptr) {
            (void)detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
                diagnostics::SpanPhase::WfpFilterEnumDestroy,
                [&]{return FwpmFilterDestroyEnumHandle0(engine_, value_);});
        }
    }

    // One layer per enumeration. WFP's filter enumeration template has no
    // "any layer" value: `FwpmFilterCreateEnumHandle0` rejects a null
    // `layerKey` with FWP_E_LAYER_NOT_FOUND, so a caller that wants every
    // filter this provider owns has to sweep the layers one at a time.
    [[nodiscard]] bool create(const GUID& layer) noexcept
    {
        return create(layer, &GuardProviderKey);
    }

    [[nodiscard]] bool createForLayer(const GUID& layer) noexcept
    {
        return create(layer, nullptr);
    }

    [[nodiscard]] bool createForBlockSweep(const GUID& layer,
        const bool removeStalePermits, const bool unrecognisedOnly) noexcept
    {
        auto request = detail::windowsWfpOwnedBlockSweepEnumeration(layer, removeStalePermits, unrecognisedOnly);
        return create(request);
    }

private:
    [[nodiscard]] bool create(
        const GUID& layer,
        const GUID* const providerKey) noexcept
    {
        FWPM_FILTER_ENUM_TEMPLATE0 request{};
        request.providerKey = const_cast<GUID*>(providerKey);
        request.layerKey = layer;
        request.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
        request.flags = filterEnumerationFlags();
        request.actionMask = 0xffffffffU;
        return create(request);
    }

    [[nodiscard]] bool create(FWPM_FILTER_ENUM_TEMPLATE0& request) noexcept
    {
        const DWORD result = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
            diagnostics::SpanPhase::WfpFilterEnumCreate,[&]{return FwpmFilterCreateEnumHandle0(
                engine_,
                &request,
                &value_);});
        return result == ERROR_SUCCESS || awgNativeFailure(2014U, result);
    }

public:
    [[nodiscard]] HANDLE get() const noexcept
    {
        return value_;
    }

private:
    HANDLE engine_{nullptr};
    HANDLE value_{nullptr};
};

// Open-mode recovery deliberately enumerates every installed WFP layer. Old
// releases may have used a layer/role this build no longer recognises. Only
// our exact provider AND sublayer plus owned container markers authorize
// deletion: BLOCK, and optionally stale PERMIT without a positive live ID.
// Filters from every other provider/sublayer remain untouched.
class LayerEnumHandle {
public:
    explicit LayerEnumHandle(const HANDLE engine) noexcept : engine_(engine) {}
    ~LayerEnumHandle()
    { if (value_) (void)detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
        diagnostics::SpanPhase::WfpLayerEnumDestroy,[&]{return FwpmLayerDestroyEnumHandle0(engine_, value_);}); }
    [[nodiscard]] bool create() noexcept
    {
        const DWORD result = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
            diagnostics::SpanPhase::WfpLayerEnumCreate,[&]{return FwpmLayerCreateEnumHandle0(engine_, nullptr, &value_);});
        return result == ERROR_SUCCESS || awgNativeFailure(2016U, result);
    }
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
private:
    HANDLE engine_{nullptr};
    HANDLE value_{nullptr};
};

[[nodiscard]] bool exactlyOwnedTransitionBlock(
    const HANDLE engine, const FWPM_FILTER0& filter) noexcept
{
    if (filter.action.type != FWP_ACTION_BLOCK || !filter.providerKey ||
        filter.flags != FWPM_FILTER_FLAG_NONE ||
        !sameBlob(filter.providerData, TransitionMarker)) return false;
    FwpmOwnedMemory<FWPM_PROVIDER0> provider;
    FwpmOwnedMemory<FWPM_SUBLAYER0> subLayer;
    return detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
            diagnostics::SpanPhase::WfpTransitionProviderLookup,
            [&]{return FwpmProviderGetByKey0(engine, filter.providerKey, provider.output());}) == ERROR_SUCCESS &&
        provider.get() && provider.get()->flags == 0U &&
        sameBlob(provider.get()->providerData, TransitionMarker) &&
        detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
            diagnostics::SpanPhase::WfpTransitionSubLayerLookup,
            [&]{return FwpmSubLayerGetByKey0(engine, &filter.subLayerKey, subLayer.output());}) == ERROR_SUCCESS &&
        subLayer.get() && subLayer.get()->flags == 0U && subLayer.get()->providerKey &&
        sameGuid(*subLayer.get()->providerKey, *filter.providerKey) &&
        sameBlob(subLayer.get()->providerData, TransitionMarker);
}

[[nodiscard]] bool collectExactlyOwnedBlocks(
    const HANDLE engine, std::vector<GUID>& blocks,
    const bool includeRetainedSplit,
    const bool removeStalePermits = false,
    const std::span<const GUID> livePermits = {},
    const bool unrecognisedOnly = false, const bool includeSessionIpv6 = false)
{
    // Operation is the sweep's fixed authority flags: retained split=1,
    // stale permits=2, unrecognised only=4. Independent sweeps stay separate.
    detail::WindowsNativeDiagnosticScope timing(detail::wfpSweepDiagnostics,
        diagnostics::SpanPhase::WfpOwnedBlockSweep,
        (includeRetainedSplit?1U:0U)|(removeStalePermits?2U:0U)|(unrecognisedOnly?4U:0U));
    blocks.clear();
    if (!providerIsOwned(engine) || !subLayerIsOwned(engine)) return false;
    const auto boundary = ownedPolicyBoundarySnapshot(engine);
    LayerEnumHandle layers(engine);
    if (!layers.create()) return false;
    for (;;) {
        FwpmOwnedMemory<FWPM_LAYER0*> entries;
        UINT32 count = 0U;
        const DWORD layerResult = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
            diagnostics::SpanPhase::WfpLayerEnumPage,
            [&]{return FwpmLayerEnum0(engine, layers.get(), 64U, entries.output(), &count);});
        if (layerResult != ERROR_SUCCESS) return awgNativeFailure(2017U, layerResult);
        detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics, diagnostics::SpanPhase::WfpLayerItems, count);
        detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics, count==0U
            ? diagnostics::SpanPhase::WfpLayerEmptyPage : count<64U
            ? diagnostics::SpanPhase::WfpLayerShortPage : diagnostics::SpanPhase::WfpLayerFullPage);
        if (!entries.get() || count == 0U) return true;
        for (UINT32 index = 0U; index < count; ++index) {
            if (!entries.get()[index]) continue;
            FilterEnumHandle filters(engine);
            // Only the unrecognised-only path excludes transition objects.
            // Its remaining final predicates require our exact provider key;
            // ask BFE for that subset without weakening any ownership check.
            // Ordinary recovery must still see private transition providers.
            const auto& layer = entries.get()[index]->layerKey;
            if (!filters.createForBlockSweep(layer, removeStalePermits, unrecognisedOnly)) return false;
            for (;;) {
                FwpmOwnedMemory<FWPM_FILTER0*> filterEntries;
                UINT32 filterCount = 0U;
                const DWORD filterResult = detail::measureWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
                    diagnostics::SpanPhase::WfpFilterEnumPage,[&]{return FwpmFilterEnum0(engine, filters.get(), 64U,
                        filterEntries.output(), &filterCount);});
                if (filterResult != ERROR_SUCCESS) return awgNativeFailure(2015U, filterResult);
                detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics, diagnostics::SpanPhase::WfpFilterItems, filterCount);
                detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics, filterCount==0U
                    ? diagnostics::SpanPhase::WfpFilterEmptyPage : filterCount<64U
                    ? diagnostics::SpanPhase::WfpFilterShortPage : diagnostics::SpanPhase::WfpFilterFullPage);
                if (!filterEntries.get() || filterCount == 0U) break;
                for (UINT32 candidate = 0U; candidate < filterCount; ++candidate) {
                    const auto* filter = filterEntries.get()[candidate];
                    if (!filter) continue;
                    // Ordinary kill-switch/coexistence recovery has no
                    // authority to release independently accepted site or
                    // application policy (including the Exclude complement).
                    if (hasOwnedTag(filter->providerData) && !detail::windowsWfpOwnedBlockSweepIncludesRole(
                            static_cast<WindowsWfpGuardFilterRole>(filter->providerData.data[5]), includeRetainedSplit)) continue;
                    if (!unrecognisedOnly && exactlyOwnedTransitionBlock(engine, *filter)) {
                        blocks.push_back(filter->filterKey);
                        detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics, diagnostics::SpanPhase::WfpOwnedBlockCandidates);
                        continue;
                    }
                    if (includeSessionIpv6 && filter->action.type == FWP_ACTION_BLOCK &&
                        isRegisteredCoexistenceDynamicFilter(*filter, true)) {
                        blocks.push_back(filter->filterKey);
                        detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics,
                            diagnostics::SpanPhase::WfpOwnedBlockCandidates);
                        continue;
                    }
                    if (unrecognisedOnly && hasOwnedTag(filter->providerData)) continue;
                    const WindowsWfpOwnedPolicyFilterSnapshot identity{
                        .providerKeyMatches = filter->providerKey &&
                            sameGuid(*filter->providerKey, GuardProviderKey),
                        .subLayerKeyMatches = sameGuid(filter->subLayerKey, GuardSubLayerKey),
                        .ownershipTagMatches = hasOwnedTag(filter->providerData),
                        .disabled = (filter->flags & FWPM_FILTER_FLAG_DISABLED) != 0U,
                        .bootTime = (filter->flags & FWPM_FILTER_FLAG_BOOTTIME) != 0U,
                    };
                    const bool stalePermit = removeStalePermits && filter->action.type == FWP_ACTION_PERMIT &&
                        std::ranges::none_of(livePermits, [&](const auto& key) { return sameGuid(key, filter->filterKey); });
                    if (windowsWfpOwnedBlockIsSafeToRemove(boundary, identity,
                            filter->action.type == FWP_ACTION_BLOCK) ||
                        (stalePermit && windowsWfpOwnedPermitIsSafeToRemove(boundary, identity, false)))
                    {
                        blocks.push_back(filter->filterKey);
                        detail::countWindowsNativeDiagnostic(detail::wfpSweepDiagnostics, diagnostics::SpanPhase::WfpOwnedBlockCandidates);
                    }
                }
                // WFP defines a short page as exhausted. Its entries have all
                // been classified; another RPC can only return an empty page.
                if (filterCount < 64U) break;
            }
        }
        if (count < 64U) return true;
    }
}

// Every filter currently attributed to our provider.
//
// Enumerating beats walking a fixed key table: after a crash, or after a
// schema change, the filters that exist are not necessarily the ones this
// build knows how to name. Anything we own but cannot account for has to be
// visible before it can be cleaned up.
// Appends the filters this provider owns in one layer. Never clears `keys`:
// the caller accumulates across layers.
using OwnedWfpEntryVisitor = std::function<void(const FWPM_FILTER0&)>;

[[nodiscard]] bool collectOwnedFiltersInLayer(
    const HANDLE engine,
    const GUID& layer,
    const WindowsWfpOwnedPolicySnapshot& boundary,
    std::vector<GUID>& keys,
    bool& allRecognised,
    const OwnedWfpEntryVisitor& visit) noexcept
{
    try {
        FilterEnumHandle enumeration(engine);
        if (!enumeration.create(layer)) return false;
        while (true) {
            FwpmOwnedMemory<FWPM_FILTER0*> entries;
            UINT32 count = 0U;
            const DWORD result = FwpmFilterEnum0(
                engine,
                enumeration.get(),
                visit ? 256U : 64U,
                entries.output(),
                &count);
            if (result != ERROR_SUCCESS) return awgNativeFailure(2015U, result);
            if (!entries.get() || !count) return true;
            for (UINT32 index = 0U; index < count; ++index) {
                const FWPM_FILTER0* entry = entries.get()[index];
                if (!entry) continue;
                if (!filterIsSafeOwnedPolicy(boundary, *entry)) {
                    // A provider collision is never adopted as our policy.
                    allRecognised = false;
                    continue;
                }
                keys.push_back(entry->filterKey);
                if (visit) visit(*entry);
            }
        }
    } catch (...) { return false; }
}

// Every filter currently attributed to our provider, across every layer this
// guard installs into. The layer list has to track `OwnedFwpmFilter`'s layer
// choice: a role placed in a layer missing from here would be invisible to
// reconciliation, so its filters would never be recognised, updated or swept.
[[nodiscard]] bool collectOwnedFilters(
    const HANDLE engine,
    std::vector<GUID>& keys,
    bool& allRecognised,
    const OwnedWfpEntryVisitor& visit = {}) noexcept
{
    keys.clear();
    allRecognised = true;
    const auto boundary = ownedPolicyBoundarySnapshot(engine);

    const GUID* const layers[] = {
        &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    for (const GUID* const layer : layers) {
        if (!collectOwnedFiltersInLayer(
                engine, *layer, boundary, keys, allRecognised, visit)) {
            return false;
        }
    }
    return true;
}

// Every filter installed in Devour's sublayer, regardless of provider. This is
// used only by uninstall cleanup: if anything foreign is sitting in our
// sublayer, deleting the sublayer would affect policy this build cannot prove
// it owns.
[[nodiscard]] bool collectGuardSubLayerFiltersInLayer(
    const HANDLE engine,
    const GUID& layer,
    const WindowsWfpOwnedPolicySnapshot& boundary,
    std::vector<GUID>& keys,
    bool& allRecognised) noexcept
{
    FilterEnumHandle enumeration(engine);
    if (!enumeration.createForLayer(layer)) {
        return false;
    }

    while (true) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 count = 0U;
        const DWORD result = FwpmFilterEnum0(
                engine,
                enumeration.get(),
                64U,
                &entries,
                &count);
        if (result != ERROR_SUCCESS) return awgNativeFailure(2015U, result);
        if (entries == nullptr) {
            return true;
        }

        for (UINT32 index = 0U; index < count; ++index) {
            const FWPM_FILTER0* entry = entries[index];
            if (entry == nullptr ||
                !sameGuid(entry->subLayerKey, GuardSubLayerKey)) {
                continue;
            }
            if (isRegisteredManagedAwgDynamicFilter(*entry) ||
                isRegisteredCoexistenceDynamicFilter(*entry)) continue;
            if (!filterIsSafeOwnedPolicy(boundary, *entry)) {
                allRecognised = false;
                continue;
            }
            keys.push_back(entry->filterKey);
        }

        void* memory = entries;
        FwpmFreeMemory0(&memory);
        if (count == 0U) {
            return true;
        }
    }
}

[[nodiscard]] bool collectGuardSubLayerFilters(
    const HANDLE engine,
    std::vector<GUID>& keys,
    bool& allRecognised) noexcept
{
    keys.clear();
    allRecognised = true;
    const auto boundary = ownedPolicyBoundarySnapshot(engine);

    const GUID* const layers[] = {
        &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    for (const GUID* const layer : layers) {
        if (!collectGuardSubLayerFiltersInLayer(
                engine, *layer, boundary, keys, allRecognised)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool containsGuid(
    const std::span<const GUID> values,
    const GUID& value) noexcept
{
    return std::any_of(
        values.begin(),
        values.end(),
        [&value](const GUID& candidate) {
            return sameGuid(candidate, value);
        });
}

[[nodiscard]] bool appendUnique(
    std::vector<GUID>& target,
    const std::span<const GUID> source) noexcept
{
    try {
        for (const GUID& key : source) {
            if (!containsGuid(target, key)) {
                target.push_back(key);
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

[[nodiscard]] bool collectExactlyOwnedPolicyFilters(
    const HANDLE engine,
    std::vector<GUID>& keys) noexcept
{
    keys.clear();

    std::vector<GUID> providerFilters;
    bool providerRecognised = true;
    if (!collectOwnedFilters(engine, providerFilters, providerRecognised) ||
        !providerRecognised) {
        return false;
    }

    std::vector<GUID> subLayerFilters;
    bool subLayerRecognised = true;
    if (!collectGuardSubLayerFilters(engine, subLayerFilters, subLayerRecognised) ||
        !subLayerRecognised) {
        return false;
    }

    return appendUnique(keys, providerFilters) &&
        appendUnique(keys, subLayerFilters);
}

[[nodiscard]] bool deleteFilters(
    const HANDLE engine,
    const std::span<const GUID> keys) noexcept
{
    for (const GUID& key : keys) {
        const DWORD result = ignoredMissingFilter(
            FwpmFilterDeleteByKey0(engine, &key));
        if (result != ERROR_SUCCESS) {
            recordWfpGuardFailure(
                WindowsWfpGuardDiagnosticOperation::DeleteFilter,
                result);
            return false;
        }
    }
    return true;
}

// No State or wrapper mutex: an emergency caller may be interrupting a native
// operation that owns either one. Never combine this BLOCK release with
// container deletion, whose refusal could roll the connectivity repair back.
[[nodiscard]] bool removeInterruptedOwnedBlocks(const DWORD transactionWaitMilliseconds = 0U) noexcept
{
    try {
        EngineHandle engine;
        if (!engine.open(false, transactionWaitMilliseconds)) return false;
        Transaction release(engine.get());
        std::vector<GUID> blocks;
        if (!release.begin() || !collectExactlyOwnedBlocks(engine.get(), blocks, true, false, {}, false, true) ||
            !deleteFilters(engine.get(), blocks) || !release.commit()) return false;
        return collectExactlyOwnedBlocks(engine.get(), blocks, true, false, {}, false, true) && blocks.empty();
    } catch (...) { return false; }
}

void removeUnusedOpenMetadata(const HANDLE engine) noexcept
{
    const AwgOptionalDiagnosticProbe optionalProbe;
    // A live independent endpoint permit or a foreign collision may refuse
    // container removal. Its separate transaction cannot roll BLOCK release
    // back or disturb the independent policy.
    Transaction metadata(engine);
    std::vector<GUID> remaining;
    if (metadata.begin() && providerIsOwned(engine) && subLayerIsOwned(engine) &&
        collectExactlyOwnedPolicyFilters(engine, remaining) && remaining.empty() &&
        ignoredMissingSubLayer(FwpmSubLayerDeleteByKey0(engine, &GuardSubLayerKey)) == ERROR_SUCCESS &&
        ignoredMissingProvider(FwpmProviderDeleteByKey0(engine, &GuardProviderKey)) == ERROR_SUCCESS)
        (void)metadata.commit();
}

// Tearing the guard down completely. Deliberately not reachable from removing
// one tunnel: dropping the sublayer and provider stops the block for every
// tunnel that is still running.
[[nodiscard]] bool deleteGlobalObjects(
    const HANDLE engine, const bool removeContainers = true) noexcept
{
    std::vector<GUID> owned;
    bool recognised = true;
    if (!collectOwnedFilters(engine, owned, recognised) || !recognised) {
        return false;
    }
    // A freshly restarted wrapper cannot infer outstanding tunnel permits
    // from its empty in-memory set. Prove that only global policy remains
    // inside the same transaction that removes it.
    for (const GUID& key : owned) {
        bool global = false;
        for (std::size_t index = 0U; index < GuardFilterKeys.size(); ++index) {
            const auto role = static_cast<WindowsWfpGuardFilterRole>(index);
            if (windowsWfpGuardRoleScope(role) ==
                    WindowsWfpGuardFilterScope::Global &&
                sameGuid(key, GuardFilterKeys[index])) {
                global = true;
                break;
            }
        }
        if (!global) {
            return false;
        }
    }
    if (!deleteFilters(engine, owned)) {
        return false;
    }
    if (!removeContainers) return true;

    if (awgCheckedResult(2105U, ignoredMissingSubLayer(
            FwpmSubLayerDeleteByKey0(
                engine,
                &GuardSubLayerKey))) != ERROR_SUCCESS) {
        return false;
    }
    return awgCheckedResult(2106U, ignoredMissingProvider(
               FwpmProviderDeleteByKey0(
                   engine,
                   &GuardProviderKey))) == ERROR_SUCCESS;
}

[[nodiscard]] bool ownedPolicyAbsent(
    const HANDLE engine) noexcept
{
    std::vector<GUID> owned;
    if (!collectExactlyOwnedPolicyFilters(engine, owned) ||
        !owned.empty()) {
        return false;
    }

    FwpmOwnedMemory<FWPM_PROVIDER0> provider;
    const DWORD providerResult = FwpmProviderGetByKey0(
            engine,
            &GuardProviderKey,
            provider.output());
    if (providerResult != static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) {
        return awgNativeFailure(providerResult == ERROR_SUCCESS ? 2020U : 2010U, providerResult);
    }

    FwpmOwnedMemory<FWPM_SUBLAYER0> subLayer;
    const DWORD subLayerResult = FwpmSubLayerGetByKey0(
               engine,
               &GuardSubLayerKey,
               subLayer.output());
    return subLayerResult == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) ||
        awgNativeFailure(subLayerResult == ERROR_SUCCESS ? 2021U : 2012U, subLayerResult);
}

class WindowsOwnedPolicyRemovalTransaction final
    : public IWindowsWfpOwnedPolicyRemovalTransaction {
public:
    [[nodiscard]] bool begin() noexcept override
    {
        try {
            if (!engine_.open()) {
                return false;
            }
            transaction_ = std::make_unique<Transaction>(engine_.get());
            return transaction_->begin();
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] std::optional<WindowsWfpOwnedPolicySnapshot>
    loadExactlyOwnedPolicySnapshot() noexcept override
    {
        if (!providerIsOwned(engine_.get()) || !subLayerIsOwned(engine_.get())) {
            return std::nullopt;
        }

        ownedFilters_.clear();
        if (!collectExactlyOwnedPolicyFilters(engine_.get(), ownedFilters_)) {
            return std::nullopt;
        }

        auto snapshot = ownedPolicyBoundarySnapshot(engine_.get());
        try {
            snapshot.filters.reserve(ownedFilters_.size());
            for (const GUID& key : ownedFilters_) {
                const auto filter = readOwnedFilterSnapshot(engine_.get(), key);
                if (!filter.has_value()) {
                    return std::nullopt;
                }
                snapshot.filters.push_back(*filter);
            }
        } catch (...) {
            return std::nullopt;
        }
        if (!windowsWfpOwnedPolicySnapshotIsSafeToRemove(snapshot)) {
            return std::nullopt;
        }
        return snapshot;
    }

    [[nodiscard]] bool deleteFilters() noexcept override
    {
        return deleteFiltersFromEngine(ownedFilters_);
    }

    [[nodiscard]] bool deleteSubLayer() noexcept override
    {
        return ignoredMissingSubLayer(
                   FwpmSubLayerDeleteByKey0(
                       engine_.get(),
                       &GuardSubLayerKey)) == ERROR_SUCCESS;
    }

    [[nodiscard]] bool deleteProvider() noexcept override
    {
        return ignoredMissingProvider(
                   FwpmProviderDeleteByKey0(
                       engine_.get(),
                       &GuardProviderKey)) == ERROR_SUCCESS;
    }

    [[nodiscard]] bool commit() noexcept override
    {
        return transaction_ != nullptr && transaction_->commit();
    }

    [[nodiscard]] bool verifyAbsent() noexcept override
    {
        return ownedPolicyAbsent(engine_.get());
    }

private:
    [[nodiscard]] bool deleteFiltersFromEngine(
        const std::span<const GUID> keys) noexcept
    {
        return devour::agent::deleteFilters(engine_.get(), keys);
    }

    EngineHandle engine_;
    std::unique_ptr<Transaction> transaction_;
    std::vector<GUID> ownedFilters_;
};

[[nodiscard]] FWPM_PROVIDER0 makeGuardProvider() noexcept
{
    FWPM_PROVIDER0 provider{};
    provider.providerKey = GuardProviderKey;
    provider.displayData.name =
        const_cast<wchar_t*>(L"Devour leak guard");
    provider.displayData.description = const_cast<wchar_t*>(
        L"Persistent provider for the Devour outbound leak guard");
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    provider.providerData.size =
        static_cast<UINT32>(ProviderMarker.size());
    provider.providerData.data =
        const_cast<UINT8*>(ProviderMarker.data());
    provider.serviceName =
        const_cast<wchar_t*>(L"DevourVpnAgent");
    return provider;
}

[[nodiscard]] FWPM_SUBLAYER0 makeGuardSubLayer() noexcept
{
    FWPM_SUBLAYER0 subLayer{};
    subLayer.subLayerKey = GuardSubLayerKey;
    subLayer.displayData.name =
        const_cast<wchar_t*>(L"Devour leak guard");
    subLayer.displayData.description = const_cast<wchar_t*>(
        L"Devour soft permits and terminating outbound blocks");
    subLayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    subLayer.providerKey =
        const_cast<GUID*>(&GuardProviderKey);
    subLayer.providerData.size =
        static_cast<UINT32>(SubLayerMarker.size());
    subLayer.providerData.data =
        const_cast<UINT8*>(SubLayerMarker.data());
    subLayer.weight = GuardSubLayerWeight;
    return subLayer;
}

[[nodiscard]] bool addProviderAndSubLayer(
    const HANDLE engine,
    PSECURITY_DESCRIPTOR securityDescriptor) noexcept
{
    const auto provider = makeGuardProvider();
    // Reconciliation runs on every tunnel change, so these two must be
    // idempotent. Re-adding an existing provider is the normal case, not an
    // error: the guard outlives any individual tunnel.
    const DWORD providerResult = FwpmProviderAdd0(
        engine,
        &provider,
        securityDescriptor);
    if (providerResult != ERROR_SUCCESS &&
        providerResult !=
            static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) {
        recordWfpGuardFailure(
            WindowsWfpGuardDiagnosticOperation::AddProvider,
            providerResult);
        return false;
    }

    const auto subLayer = makeGuardSubLayer();
    const DWORD subLayerResult = FwpmSubLayerAdd0(
        engine,
        &subLayer,
        securityDescriptor);
    if (subLayerResult == ERROR_SUCCESS ||
        subLayerResult ==
            static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) {
        return true;
    }
    recordWfpGuardFailure(
        WindowsWfpGuardDiagnosticOperation::AddSubLayer,
        subLayerResult);
    return false;
}

[[nodiscard]] std::uint32_t ipv4HostValue(
    const WireGuardIpAddress& address) noexcept
{
    return (static_cast<std::uint32_t>(address.bytes[0]) << 24U) |
        (static_cast<std::uint32_t>(address.bytes[1]) << 16U) |
        (static_cast<std::uint32_t>(address.bytes[2]) << 8U) |
        static_cast<std::uint32_t>(address.bytes[3]);
}

[[nodiscard]] std::uint32_t ipv4Mask(
    const std::uint8_t prefixLength) noexcept
{
    if (prefixLength == 0U) {
        return 0U;
    }
    return std::numeric_limits<std::uint32_t>::max()
        << (32U - prefixLength);
}

[[nodiscard]] bool prefixLess(
    const WireGuardIpPrefix& left, const WireGuardIpPrefix& right) noexcept
{
    if (left.address.bytes != right.address.bytes) {
        return left.address.bytes < right.address.bytes;
    }
    return left.prefixLength < right.prefixLength;
}

[[nodiscard]] bool prefixContains(
    const WireGuardIpPrefix& prefix, const WireGuardIpAddress& address) noexcept
{
    return address.family == WireGuardAddressFamily::Ipv4 &&
        (ipv4HostValue(address) & ipv4Mask(prefix.prefixLength)) ==
            ipv4HostValue(prefix.address);
}

class OwnedFwpmFilter {
public:
    OwnedFwpmFilter(
        const WindowsWfpGuardFilter& desired,
        const WireGuardEndpoint& endpoint)
        : tag_(makeGuardTag(desired, endpoint))
        , key_(filterKey(desired))
    {
        if (desired.conditions.size() > MaximumNativeGuardConditions)
            throw std::invalid_argument("WFP filter condition bound exceeded");
        value_.filterKey = key_;
        value_.displayData.name =
            const_cast<wchar_t*>(filterName(desired.role));
        value_.displayData.description = const_cast<wchar_t*>(
            L"Devour persistent outbound leak policy");
        value_.flags = desired.persistent
            ? FWPM_FILTER_FLAG_PERSISTENT
            : FWPM_FILTER_FLAG_NONE;
        value_.providerKey =
            const_cast<GUID*>(&GuardProviderKey);
        value_.providerData.size =
            static_cast<UINT32>(windowsWfpGuardOwnershipTagSize(desired));
        value_.providerData.data = tag_.data();
        value_.layerKey =
            desired.family == WireGuardAddressFamily::Ipv4
            ? FWPM_LAYER_ALE_AUTH_CONNECT_V4
            : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        value_.subLayerKey = GuardSubLayerKey;
        // FWP_UINT8 is a range index, not an arbitrary byte: BFE accepts
        // only 0..15 and places the index in the high four weight bits.
        // Keep the established ranges 0..14; reserve explicit ordered slots
        // at the bottom of range 15 for logical priorities 15, 16, 17, ... .
        // Thus supplemental LAN16 and DNS17 remain above LAN15/isolation14,
        // while the pinned-engine maximum block still wins over all of them.
        value_.weight.type = desired.maximumWeight || desired.weight >= 15U ? FWP_UINT64 : FWP_UINT8;
        if (desired.maximumWeight || desired.weight >= 15U) {
            if (!desired.maximumWeight) maximumWeight_ = (UINT64{15U} << 60U) + (desired.weight - 15U);
            value_.weight.uint64 = &maximumWeight_;
        }
        else value_.weight.uint8 = desired.weight;
        value_.action.type =
            desired.action == WindowsWfpGuardAction::Permit
            ? FWP_ACTION_PERMIT
            : FWP_ACTION_BLOCK;

        for (const WindowsWfpGuardCondition& condition :
             desired.conditions) {
            addCondition(condition);
        }
        value_.numFilterConditions =
            static_cast<UINT32>(conditionCount_);
        value_.filterCondition = conditions_.data();
    }

    [[nodiscard]] const FWPM_FILTER0& get() const noexcept
    {
        return value_;
    }

    [[nodiscard]] FWPM_FILTER0& get() noexcept
    {
        return value_;
    }

private:
    void addCondition(
        const WindowsWfpGuardCondition& desired) noexcept
    {
        const std::size_t index = conditionCount_;
        FWPM_FILTER_CONDITION0& condition =
            conditions_[index];
        condition.matchType = FWP_MATCH_EQUAL;

        switch (desired.kind) {
        case WindowsWfpGuardConditionKind::NextHopInterfaceNotEqual:
        case WindowsWfpGuardConditionKind::LocalInterfaceNotEqual:
            condition.fieldKey = desired.kind == WindowsWfpGuardConditionKind::NextHopInterfaceNotEqual
                ? FWPM_CONDITION_IP_NEXTHOP_INTERFACE : FWPM_CONDITION_IP_LOCAL_INTERFACE;
            condition.matchType = FWP_MATCH_NOT_EQUAL;
            integers_[index] = desired.integerValue;
            condition.conditionValue.type = FWP_UINT64;
            condition.conditionValue.uint64 = &integers_[index];
            break;
        case WindowsWfpGuardConditionKind::ArrivalInterface:
            condition.fieldKey = FWPM_CONDITION_IP_ARRIVAL_INTERFACE;
            integers_[index] = desired.integerValue;
            condition.conditionValue.type = FWP_UINT64;
            condition.conditionValue.uint64 = &integers_[index];
            break;
        case WindowsWfpGuardConditionKind::NextHopInterfaceEmpty:
            condition.fieldKey = FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
            condition.conditionValue.type = FWP_EMPTY;
            break;
        case WindowsWfpGuardConditionKind::ApplicationId:
            condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            appIds_[index].size = static_cast<UINT32>(desired.applicationId.size());
            appIds_[index].data = const_cast<UINT8*>(desired.applicationId.data());
            condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            condition.conditionValue.byteBlob = &appIds_[index];
            break;
        case WindowsWfpGuardConditionKind::UserIdentity:
            condition.fieldKey = FWPM_CONDITION_ALE_USER_ID;
            appIds_[index].size = static_cast<UINT32>(desired.userSecurityDescriptor.size());
            appIds_[index].data = const_cast<UINT8*>(desired.userSecurityDescriptor.data());
            condition.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
            condition.conditionValue.sd = &appIds_[index];
            break;
        case WindowsWfpGuardConditionKind::LocalInterface:
            condition.fieldKey =
                FWPM_CONDITION_IP_LOCAL_INTERFACE;
            integers_[index] = desired.integerValue;
            condition.conditionValue.type = FWP_UINT64;
            condition.conditionValue.uint64 =
                &integers_[index];
            break;
        case WindowsWfpGuardConditionKind::Flags:
            condition.fieldKey = FWPM_CONDITION_FLAGS;
            condition.matchType = FWP_MATCH_FLAGS_ALL_SET;
            condition.conditionValue.type = FWP_UINT32;
            condition.conditionValue.uint32 =
                static_cast<UINT32>(desired.integerValue);
            break;
        case WindowsWfpGuardConditionKind::NextHopInterface:
            condition.fieldKey =
                FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
            integers_[index] = desired.integerValue;
            condition.conditionValue.type = FWP_UINT64;
            condition.conditionValue.uint64 =
                &integers_[index];
            break;
        case WindowsWfpGuardConditionKind::RemoteAddress:
            condition.fieldKey =
                FWPM_CONDITION_IP_REMOTE_ADDRESS;
            if (desired.addressPrefix->address.family ==
                WireGuardAddressFamily::Ipv4) {
                v4Masks_[index].addr = ipv4HostValue(
                    desired.addressPrefix->address);
                v4Masks_[index].mask = ipv4Mask(
                    desired.addressPrefix->prefixLength);
                condition.conditionValue.type =
                    FWP_V4_ADDR_MASK;
                condition.conditionValue.v4AddrMask =
                    &v4Masks_[index];
            } else {
                std::copy(
                    desired.addressPrefix->address.bytes.begin(),
                    desired.addressPrefix->address.bytes.end(),
                    std::begin(v6Masks_[index].addr));
                v6Masks_[index].prefixLength =
                    desired.addressPrefix->prefixLength;
                condition.conditionValue.type =
                    FWP_V6_ADDR_MASK;
                condition.conditionValue.v6AddrMask =
                    &v6Masks_[index];
            }
            break;
        case WindowsWfpGuardConditionKind::IpProtocol:
            condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            condition.conditionValue.type = FWP_UINT8;
            condition.conditionValue.uint8 =
                static_cast<UINT8>(desired.integerValue);
            break;
        case WindowsWfpGuardConditionKind::LocalPort:
            condition.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            condition.conditionValue.type = FWP_UINT16;
            condition.conditionValue.uint16 =
                static_cast<UINT16>(desired.integerValue);
            break;
        case WindowsWfpGuardConditionKind::RemotePort:
            condition.fieldKey =
                FWPM_CONDITION_IP_REMOTE_PORT;
            condition.conditionValue.type = FWP_UINT16;
            condition.conditionValue.uint16 =
                static_cast<UINT16>(desired.integerValue);
            break;
        }

        ++conditionCount_;
    }

    FWPM_FILTER0 value_{};
    UINT64 maximumWeight_{(std::numeric_limits<UINT64>::max)()};
    std::array<std::uint8_t, GuardTagBytes> tag_{};
    GUID key_{};
    std::array<FWPM_FILTER_CONDITION0, MaximumNativeGuardConditions> conditions_{};
    std::array<UINT64, MaximumNativeGuardConditions> integers_{};
    std::array<FWP_V4_ADDR_AND_MASK, MaximumNativeGuardConditions> v4Masks_{};
    std::array<FWP_V6_ADDR_AND_MASK, MaximumNativeGuardConditions> v6Masks_{};
    std::array<FWP_BYTE_BLOB, MaximumNativeGuardConditions> appIds_{};
    std::size_t conditionCount_{0U};
};

[[nodiscard]] bool sameConditionValue(
    const FWP_CONDITION_VALUE0& actual,
    const FWP_CONDITION_VALUE0& expected) noexcept
{
    if (actual.type != expected.type) {
        return false;
    }

    switch (actual.type) {
    case FWP_EMPTY:
        return true;
    case FWP_BYTE_BLOB_TYPE:
        return actual.byteBlob && expected.byteBlob &&
            actual.byteBlob->size == expected.byteBlob->size &&
            actual.byteBlob->size > 0U && actual.byteBlob->size <= 8192U &&
            actual.byteBlob->data && expected.byteBlob->data &&
            std::memcmp(actual.byteBlob->data, expected.byteBlob->data, actual.byteBlob->size) == 0;
    case FWP_SECURITY_DESCRIPTOR_TYPE:
        return actual.sd && expected.sd && actual.sd->size == expected.sd->size &&
            actual.sd->size > 0U && actual.sd->size <= 4096U && actual.sd->data && expected.sd->data &&
            std::memcmp(actual.sd->data, expected.sd->data, actual.sd->size) == 0;
    case FWP_UINT8:
        return actual.uint8 == expected.uint8;
    case FWP_UINT16:
        return actual.uint16 == expected.uint16;
    case FWP_UINT32:
        return actual.uint32 == expected.uint32;
    case FWP_UINT64:
        return actual.uint64 != nullptr &&
            expected.uint64 != nullptr &&
            *actual.uint64 == *expected.uint64;
    case FWP_V4_ADDR_MASK:
        return actual.v4AddrMask != nullptr &&
            expected.v4AddrMask != nullptr &&
            actual.v4AddrMask->addr ==
                expected.v4AddrMask->addr &&
            actual.v4AddrMask->mask ==
                expected.v4AddrMask->mask;
    case FWP_V6_ADDR_MASK:
        return actual.v6AddrMask != nullptr &&
            expected.v6AddrMask != nullptr &&
            actual.v6AddrMask->prefixLength ==
                expected.v6AddrMask->prefixLength &&
            std::memcmp(
                actual.v6AddrMask->addr,
                expected.v6AddrMask->addr,
                16U) == 0;
    default:
        return false;
    }
}

[[nodiscard]] bool sameCondition(
    const FWPM_FILTER_CONDITION0& actual,
    const FWPM_FILTER_CONDITION0& expected) noexcept
{
    return sameGuid(actual.fieldKey, expected.fieldKey) &&
        actual.matchType == expected.matchType &&
        sameConditionValue(
            actual.conditionValue,
            expected.conditionValue);
}

[[nodiscard]] bool sameConditions(
    const FWPM_FILTER0& actual,
    const FWPM_FILTER0& expected) noexcept
{
    if (actual.numFilterConditions !=
            expected.numFilterConditions ||
        actual.numFilterConditions > MaximumNativeGuardConditions) {
        return false;
    }
    if (actual.numFilterConditions == 0U) {
        return true;
    }
    if (actual.filterCondition == nullptr ||
        expected.filterCondition == nullptr) {
        return false;
    }

    std::array<bool, MaximumNativeGuardConditions> matched{};
    for (UINT32 expectedIndex = 0U;
         expectedIndex < expected.numFilterConditions;
         ++expectedIndex) {
        bool found = false;
        for (UINT32 actualIndex = 0U;
             actualIndex < actual.numFilterConditions;
             ++actualIndex) {
            if (!matched[actualIndex] &&
                sameCondition(
                    actual.filterCondition[actualIndex],
                    expected.filterCondition[expectedIndex])) {
                matched[actualIndex] = true;
                found = true;
                break;
            }
        }
        if (!found) {
            return false;
        }
    }
    return true;
}

// Filter flags the engine sets for itself, which a caller therefore must not
// expect to read back from what it wrote.
//
// `FWPM_FILTER_FLAG_INDEXED` is BFE's own note that it chose to index this
// filter for faster classification — it decides that from the condition set,
// nobody requests it, and it appears on read-back only. Comparing it made
// every filter BFE indexed (in practice the DHCP permits, which condition on
// protocol plus two ports) differ from the filter we had just written
// successfully: `observeExactly` could never confirm the guard, and
// reconciliation re-wrote those filters on every pass, which is precisely the
// ALE reauthorization churn the "already exactly right" check exists to avoid.
//
// Every other flag stays in the comparison, `FWPM_FILTER_FLAG_DISABLED`
// included: a filter that is not enforcing is not the filter we asked for, and
// reconciliation should replace it.
inline constexpr UINT32 EngineOwnedFilterFlags =
    FWPM_FILTER_FLAG_INDEXED;

[[nodiscard]] bool sameFilterFlags(
    const UINT32 actual,
    const UINT32 expected,
    const bool allowDisabled) noexcept
{
    const UINT32 ignoredFlags = EngineOwnedFilterFlags |
        (allowDisabled ? FWPM_FILTER_FLAG_DISABLED : 0U);
    return (actual & ~ignoredFlags) == (expected & ~ignoredFlags);
}

[[nodiscard]] bool sameFilter(
    const FWPM_FILTER0& actual,
    const FWPM_FILTER0& expected,
    const bool allowDisabled = false) noexcept
{
    return sameGuid(actual.filterKey, expected.filterKey) &&
        sameFilterFlags(actual.flags, expected.flags, allowDisabled) &&
        actual.providerKey != nullptr &&
        expected.providerKey != nullptr &&
        sameGuid(*actual.providerKey, *expected.providerKey) &&
        sameBlob(
            actual.providerData,
            std::span<const std::uint8_t>(
                expected.providerData.data,
                expected.providerData.size)) &&
        sameGuid(actual.layerKey, expected.layerKey) &&
        sameGuid(actual.subLayerKey, expected.subLayerKey) &&
        ((actual.weight.type == FWP_UINT8 && expected.weight.type == FWP_UINT8 &&
            actual.weight.uint8 == expected.weight.uint8) ||
         (actual.weight.type == FWP_UINT64 && expected.weight.type == FWP_UINT64 &&
            actual.weight.uint64 && expected.weight.uint64 && *actual.weight.uint64 == *expected.weight.uint64)) &&
        actual.action.type == expected.action.type &&
        sameConditions(actual, expected);
}

struct ManagedAwgEndpointRegistration {
    // A provider belongs to this dynamic BFE session. Sharing its key with a
    // different session both collides and violates WFP's dynamic references.
    GUID provider{};
    GUID key{};
    WindowsWfpGuardFilter filter;
    WireGuardEndpoint endpoint;
    std::array<std::uint8_t, 52U> tag{};
};
std::mutex managedAwgRegistrationMutex;
std::vector<std::shared_ptr<ManagedAwgEndpointRegistration>> managedAwgRegistrations;

void configureManagedAwgFilter(OwnedFwpmFilter& filter,
    const ManagedAwgEndpointRegistration& registration) noexcept
{
    auto& value = filter.get();
    value.filterKey = registration.key;
    value.flags = FWPM_FILTER_FLAG_NONE;
    value.providerKey = const_cast<GUID*>(&registration.provider);
    value.providerData = {static_cast<UINT32>(registration.tag.size()),
        const_cast<UINT8*>(registration.tag.data())};
    value.displayData.name = const_cast<wchar_t*>(L"Devour managed AWG dynamic endpoint");
    value.displayData.description = const_cast<wchar_t*>(L"Exact pinned helper application and signed endpoint");
}

bool isRegisteredManagedAwgDynamicFilter(const FWPM_FILTER0& actual) noexcept
{
    if (!actual.providerKey ||
        (actual.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0U) return false;
    try {
        std::scoped_lock lock(managedAwgRegistrationMutex);
        for (const auto& registration : managedAwgRegistrations) {
            if (!sameGuid(actual.filterKey, registration->key)) continue;
            OwnedFwpmFilter expected(registration->filter, registration->endpoint);
            configureManagedAwgFilter(expected, *registration);
            return sameFilter(actual, expected.get());
        }
    } catch (...) {}
    return false;
}

struct CoexistenceRegistration {
    GUID provider{};
    GUID key{};
    GUID subLayer{GuardSubLayerKey};
    WindowsWfpGuardFilter filter;
    bool xrayEndpoint{false};
    bool dnsGuard{false};
};
std::mutex coexistenceRegistrationMutex;
std::vector<std::shared_ptr<CoexistenceRegistration>> coexistenceRegistrations;
inline constexpr std::array<UINT8, 8U> CoexistenceMarker{'R','B','C','O','E','X','0','1'};

void configureCoexistenceFilter(OwnedFwpmFilter& filter,
    const CoexistenceRegistration& registration) noexcept
{
    auto& value = filter.get();
    value.filterKey = registration.key;
    value.providerKey = const_cast<GUID*>(&registration.provider);
    value.subLayerKey = registration.subLayer;
    value.flags = FWPM_FILTER_FLAG_NONE;
    value.providerData = {static_cast<UINT32>(CoexistenceMarker.size()),
        const_cast<UINT8*>(CoexistenceMarker.data())};
    value.displayData.name = const_cast<wchar_t*>(registration.dnsGuard
        ? L"Devour connected tunnel session guard" : registration.xrayEndpoint
        ? L"Devour Xray dynamic endpoint" : L"Devour foreign split VPN coexistence");
    value.displayData.description = const_cast<wchar_t*>(registration.dnsGuard
        ? L"Exact session protection; dynamic lifetime" : registration.xrayEndpoint
        ? L"Exact pinned Xray application, physical interface and endpoint tuple"
        : L"Dynamic interface/prefix or application/underlay permit");
}

bool isRegisteredCoexistenceDynamicFilter(const FWPM_FILTER0& actual, const bool publicIpv6BlockOnly) noexcept
{
    if (!actual.providerKey || (actual.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0U) return false;
    try {
        std::scoped_lock lock(coexistenceRegistrationMutex);
        for (const auto& registration : coexistenceRegistrations) {
            if (!sameGuid(actual.filterKey, registration->key) ||
                !sameGuid(*actual.providerKey, registration->provider)) continue;
            if (publicIpv6BlockOnly && (registration->filter.action != WindowsWfpGuardAction::Block ||
                registration->filter.conditions.size() != 1U ||
                registration->filter.conditions.front().addressPrefix != PublicIpv6Prefix)) continue;
            OwnedFwpmFilter expected(registration->filter, {});
            configureCoexistenceFilter(expected, *registration);
            return sameFilter(actual, expected.get());
        }
    } catch (...) {}
    return false;
}

WindowsWfpCoexistencePublicationDetail coexistenceFilterDetail(
    const WindowsWfpGuardFilter& filter, const std::uint32_t ordinal) noexcept
{
    WindowsWfpCoexistencePublicationDetail detail;
    detail.filterOrdinal = ordinal;
    detail.role = static_cast<std::uint32_t>(filter.role);
    detail.conditionCount = static_cast<std::uint32_t>(filter.conditions.size());
    for (const auto& condition : filter.conditions) {
        detail.conditionKinds |= std::uint32_t{1U} << static_cast<unsigned>(condition.kind);
        detail.applicationIdBytes += condition.applicationId.size();
    }
    // Stable, pointer-free ordered serialization. It distinguishes different
    // LAN prefixes, LUIDs, remote tuples and opaque ALE identities without
    // putting any raw address/path/blob into the numeric diagnostic log.
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digest(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (digest && EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) == 1) {
        bool valid = true;
        const auto bytes = [&](const void* value, const std::size_t size) {
            if (size && EVP_DigestUpdate(digest.get(), value, size) != 1) valid = false;
        };
        const auto integer = [&](const std::uint64_t value) {
            std::array<std::uint8_t, 8U> encoded{};
            for (unsigned i = 0U; i < encoded.size(); ++i) encoded[i] = static_cast<std::uint8_t>(value >> (8U * i));
            bytes(encoded.data(), encoded.size());
        };
        integer(filter.conditions.size());
        for (const auto& condition : filter.conditions) {
            integer(static_cast<std::uint64_t>(condition.kind));
            integer(condition.integerValue);
            integer(condition.addressPrefix.has_value());
            if (condition.addressPrefix) {
                integer(static_cast<std::uint64_t>(condition.addressPrefix->address.family));
                bytes(condition.addressPrefix->address.bytes.data(), condition.addressPrefix->address.bytes.size());
                integer(condition.addressPrefix->prefixLength);
            }
            integer(condition.applicationId.size());
            bytes(condition.applicationId.data(), condition.applicationId.size());
            integer(condition.userSecurityDescriptor.size());
            bytes(condition.userSecurityDescriptor.data(), condition.userSecurityDescriptor.size());
        }
        std::array<std::uint8_t, 32U> hash{};
        unsigned length{};
        if (valid && EVP_DigestFinal_ex(digest.get(), hash.data(), &length) == 1 && length == hash.size())
            for (std::size_t word = 0U; word < detail.conditionDigest.size(); ++word)
                for (unsigned byte = 0U; byte < 8U; ++byte)
                    detail.conditionDigest[word] |= static_cast<std::uint64_t>(hash[word * 8U + byte]) << (8U * byte);
    }
    return detail;
}

bool recordCoexistencePublicationFailure(WindowsWfpCoexistencePublicationDetail& detail,
    const std::uint32_t operation, const DWORD status) noexcept
{
    detail.operation = operation;
    detail.status = status;
    (void)awgNativeFailure(operation, status);
    // This event is unconditional: WG and ordinary health refreshes need not
    // have an active managed-AWG diagnostic scope. The mask is the complete
    // condition-kind set; Count is the zero-based filter ordinal (UINT32_MAX
    // for session/metadata failures), Configured is the exact role.
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 26U},
        {diagnostics::Field::ApiError, operation}, {diagnostics::Field::SystemError, status},
        {diagnostics::Field::Count, detail.filterOrdinal}, {diagnostics::Field::Configured, detail.role},
        {diagnostics::Field::GuardError, detail.conditionKinds},
        {diagnostics::Field::PrefixLength, detail.conditionCount}, {diagnostics::Field::Success, 0U},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    if (detail.filterOrdinal != UINT32_MAX) diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 27U},
        {diagnostics::Field::Count, detail.filterOrdinal}, {diagnostics::Field::Configured, detail.role},
        {diagnostics::Field::ConditionDigest0, detail.conditionDigest[0]},
        {diagnostics::Field::ConditionDigest1, detail.conditionDigest[1]},
        {diagnostics::Field::ConditionDigest2, detail.conditionDigest[2]},
        {diagnostics::Field::ConditionDigest3, detail.conditionDigest[3]},
        {diagnostics::Field::ApplicationIdBytes, detail.applicationIdBytes},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    return false;
}

class SystemCoexistenceFilterApi final : public IWindowsWfpCoexistenceFilterApi {
public:
    DWORD addFilter(const HANDLE engine, const FWPM_FILTER0& filter,
        PSECURITY_DESCRIPTOR security) override
    {
        return FwpmFilterAdd0(engine, &filter, security, nullptr);
    }
};

class CoexistencePermitSession {
public:
    explicit CoexistencePermitSession(const bool xrayEndpoint = false, const bool dnsGuard = false)
        : xrayEndpoint_(xrayEndpoint), dnsGuard_(dnsGuard) {}
    ~CoexistencePermitSession() { (void)close(); }
    [[nodiscard]] bool close() noexcept
    {
        if (!engine_.close()) return false;
        const std::scoped_lock lock(coexistenceRegistrationMutex);
        for (const auto& registration : registrations_) std::erase(coexistenceRegistrations, registration);
        registrations_.clear();
        filters_.clear();
        heldFiles_.clear();
        return true;
    }
    [[nodiscard]] const std::vector<WindowsWfpGuardFilter>& filters() const noexcept { return filters_; }
    [[nodiscard]] const WindowsWfpCoexistencePublicationDetail& failure() const noexcept { return failure_; }
    [[nodiscard]] bool observe() const noexcept
    {
        failure_ = {};
        try {
        for (std::size_t ordinal = 0U; ordinal < registrations_.size(); ++ordinal) {
            const auto& registration = registrations_[ordinal];
            failure_ = coexistenceFilterDetail(registration->filter, static_cast<std::uint32_t>(ordinal));
            FwpmOwnedMemory<FWPM_FILTER0> actual;
            OwnedFwpmFilter expected(registration->filter, {});
            configureCoexistenceFilter(expected, *registration);
            const DWORD result = FwpmFilterGetByKey0(engine_.get(), &registration->key, actual.output());
            if (result != ERROR_SUCCESS) return recordCoexistencePublicationFailure(failure_, 2022U, result);
            if (!actual.get() || !sameFilter(*actual.get(), expected.get()))
                return recordCoexistencePublicationFailure(failure_, 2023U, ERROR_INVALID_DATA);
        }
        return true;
        } catch (const std::bad_alloc&) {
            return recordCoexistencePublicationFailure(failure_, 2098U, ERROR_NOT_ENOUGH_MEMORY);
        } catch (...) {
            return recordCoexistencePublicationFailure(failure_, 2099U, ERROR_UNHANDLED_EXCEPTION);
        }
    }
    [[nodiscard]] bool replace(const std::vector<WindowsWfpGuardFilter>& filters,
        std::vector<std::shared_ptr<void>> heldFiles) noexcept
    {
        failure_ = {};
        WindowsManagedAwgDiagnosticScope diagnosticScope;
        const auto nativeFailure = [&] {
            const auto native = windowsManagedAwgDiagnosticDetail();
            return recordCoexistencePublicationFailure(failure_, static_cast<std::uint32_t>(native.step), native.status);
        };
        try {
        // An unchanged observation is not a policy write: avoid reauthorizing
        // every live foreign flow on each service health poll.
        if (filters == filters_) return observe();
        if (filters.empty()) return close() || nativeFailure();
        auto nextFilters = filters;
        if (!engine_.open(true)) return nativeFailure();
        SecurityDescriptor descriptor;
        if (!descriptor.create()) return nativeFailure();
        Transaction transaction(engine_.get());
        if (!transaction.begin()) return nativeFailure();
        if (registrations_.empty()) {
            const HRESULT guid = CoCreateGuid(&provider_);
            if (FAILED(guid)) return recordCoexistencePublicationFailure(failure_, 2024U, static_cast<DWORD>(guid));
            FWPM_PROVIDER0 provider{};
            provider.providerKey = provider_;
            provider.displayData.name = const_cast<wchar_t*>(xrayEndpoint_
                ? L"Devour Xray dynamic endpoint" : L"Devour dynamic VPN coexistence");
            provider.providerData = {static_cast<UINT32>(CoexistenceMarker.size()),
                const_cast<UINT8*>(CoexistenceMarker.data())};
            const DWORD result = FwpmProviderAdd0(engine_.get(), &provider, descriptor.get());
            if (result != ERROR_SUCCESS) return recordCoexistencePublicationFailure(failure_, 2103U, result);
            if (dnsGuard_) {
                const HRESULT subLayerGuid = CoCreateGuid(&subLayer_);
                if (FAILED(subLayerGuid)) return recordCoexistencePublicationFailure(failure_, 2024U, static_cast<DWORD>(subLayerGuid));
                FWPM_SUBLAYER0 subLayer{};
                subLayer.subLayerKey = subLayer_;
                subLayer.providerKey = &provider_;
                subLayer.displayData.name = const_cast<wchar_t*>(L"Devour connected tunnel session guard");
                subLayer.weight = (std::numeric_limits<UINT16>::max)();
                const DWORD status = FwpmSubLayerAdd0(engine_.get(), &subLayer, descriptor.get());
                if (status != ERROR_SUCCESS) return recordCoexistencePublicationFailure(failure_, 2104U, status);
            }
        }
        std::vector<std::shared_ptr<CoexistenceRegistration>> staged;
        SystemCoexistenceFilterApi nativeApi;
        for (const auto& filter : filters) {
            failure_ = coexistenceFilterDetail(filter, static_cast<std::uint32_t>(staged.size()));
            auto registration = std::make_shared<CoexistenceRegistration>();
            registration->provider = provider_;
            registration->filter = filter;
            registration->xrayEndpoint = xrayEndpoint_;
            registration->dnsGuard = dnsGuard_;
            registration->subLayer = dnsGuard_ ? subLayer_ : GuardSubLayerKey;
            const HRESULT guid = CoCreateGuid(&registration->key);
            if (FAILED(guid)) return recordCoexistencePublicationFailure(failure_, 2024U, static_cast<DWORD>(guid));
            if (!addWindowsWfpCoexistenceFilter(nativeApi, engine_.get(), descriptor.get(), filter,
                    registration->provider, registration->subLayer, registration->key,
                    static_cast<std::uint32_t>(staged.size()), failure_, xrayEndpoint_, dnsGuard_)) return false;
            staged.push_back(std::move(registration));
        }
        for (const auto& old : registrations_) {
            failure_ = coexistenceFilterDetail(old->filter,
                static_cast<std::uint32_t>(&old - registrations_.data()));
            const DWORD result = ignoredMissingFilter(FwpmFilterDeleteByKey0(engine_.get(), &old->key));
            if (result != ERROR_SUCCESS) return recordCoexistencePublicationFailure(failure_, 2101U, result);
        }
        // Publish exact live recognition before commit becomes visible. The
        // old registrations stay recognised until the atomic swap completes.
        const std::scoped_lock lock(coexistenceRegistrationMutex);
        failure_ = {};
        coexistenceRegistrations.reserve(coexistenceRegistrations.size() + staged.size());
        if (!transaction.commit()) return nativeFailure();
        for (const auto& old : registrations_) std::erase(coexistenceRegistrations, old);
        coexistenceRegistrations.insert(coexistenceRegistrations.end(), staged.begin(), staged.end());
        registrations_ = std::move(staged);
        filters_ = std::move(nextFilters);
        heldFiles_ = std::move(heldFiles);
        return observe();
        } catch (const std::bad_alloc&) {
            return recordCoexistencePublicationFailure(failure_, 2098U, ERROR_NOT_ENOUGH_MEMORY);
        } catch (...) {
            return recordCoexistencePublicationFailure(failure_, 2099U, ERROR_UNHANDLED_EXCEPTION);
        }
    }
private:
    EngineHandle engine_;
    GUID provider_{};
    GUID subLayer_{};
    std::vector<std::shared_ptr<CoexistenceRegistration>> registrations_;
    std::vector<WindowsWfpGuardFilter> filters_;
    std::vector<std::shared_ptr<void>> heldFiles_;
    bool xrayEndpoint_{false};
    bool dnsGuard_{false};
    mutable WindowsWfpCoexistencePublicationDetail failure_{};
};

struct StandbyProbeFilters {
    std::uint64_t interfaceLuid;
    std::vector<WindowsWfpGuardFilter> permits;
    std::vector<WindowsWfpGuardFilter> dnsPermits;
    std::vector<WindowsWfpGuardFilter> isolation;
};

StandbyProbeFilters makeStandbyProbeFilters(const std::uint64_t luid,
    const std::span<const WireGuardIpAddress> dnsServers,
    const std::vector<std::uint8_t>& application, const std::vector<std::uint8_t>& identity)
{
    StandbyProbeFilters result{.interfaceLuid = luid};
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        const auto role = family == WireGuardAddressFamily::Ipv4
            ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6;
        // Match each interface independently: a wrongly bound local source
        // cannot authorize a different next hop, and an unbound application
        // cannot use a stale diagnostic route after a route preference change.
        for (const auto kind : {WindowsWfpGuardConditionKind::LocalInterface,
                WindowsWfpGuardConditionKind::NextHopInterface,
                WindowsWfpGuardConditionKind::ArrivalInterface}) {
            result.isolation.push_back(makeFilter(role, family, WindowsWfpGuardAction::Block,
                14U, false, luid, {integerCondition(kind, luid)}));
        }
        const auto permit = [&](const unsigned protocol, const unsigned port,
                                const WireGuardIpAddress* remote) {
            auto filter = makeFilter(role, family, WindowsWfpGuardAction::Permit, 13U, false, luid,
                {localInterfaceCondition(luid), interfaceCondition(luid),
                    integerCondition(WindowsWfpGuardConditionKind::IpProtocol, protocol),
                    integerCondition(WindowsWfpGuardConditionKind::RemotePort, port),
                    {.kind = WindowsWfpGuardConditionKind::ApplicationId, .applicationId = application},
                    {.kind = WindowsWfpGuardConditionKind::UserIdentity, .userSecurityDescriptor = identity}});
            if (remote) filter.conditions.push_back(addressCondition(*remote,
                family == WireGuardAddressFamily::Ipv4 ? 32U : 128U));
            appendDynamicInterfacePermitPair(result.permits, filter);
            filter.weight = 15U;
            appendDynamicInterfacePermitPair(result.isolation, filter);
            if (remote) appendDynamicInterfacePermitPair(result.dnsPermits, std::move(filter));
        };
        permit(TcpProtocol, 443U, nullptr);
        for (const auto& dns : dnsServers) if (dns.family == family) {
            permit(UdpProtocol, DnsPort, &dns);
            permit(TcpProtocol, DnsPort, &dns);
        }
    }
    return result;
}

[[nodiscard]] bool readOpenVpnApplications(const std::vector<WindowsForeignVpnOuterTransport>& required,
    std::vector<WindowsWfpForeignApplication>& applications,
    std::vector<std::shared_ptr<void>>& heldFiles)
{
    for (const auto& outer : required) {
        auto app = std::ranges::find_if(applications, [&](const auto& value) {
            return _wcsicmp(value.executablePath.c_str(), outer.executablePath.c_str()) == 0;
        });
        if (app == applications.end()) {
            const auto proof = pinWindowsOpenVpnImage(outer.executablePath, heldFiles);
            if (proof == WindowsOpenVpnImageProof::Untrusted) return awgNativeFailure(2257U);
            FwpmOwnedMemory<FWP_BYTE_BLOB> appId;
            const DWORD status = FwpmGetAppIdFromFileName0(outer.executablePath.c_str(), appId.output());
            if (status != ERROR_SUCCESS) return awgNativeFailure(2255U, status);
            if (!appId.get() || !appId.get()->data || !appId.get()->size || appId.get()->size > 4096U)
                return awgNativeFailure(2256U);
            applications.push_back({.executablePath = outer.executablePath,
                .applicationId = {appId.get()->data, appId.get()->data + appId.get()->size}, .imageProof = proof});
            app = std::prev(applications.end());
        }
        // A writable chain may publish only a remote-endpoint proof. Never
        // silently downgrade a protected UDP/local-port proof during pinning.
        if (outer.proof != WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
            outer.proof != WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint &&
            outer.proof != WindowsForeignVpnTransportProof::ReconnectingOpenVpn &&
            app->imageProof != WindowsOpenVpnImageProof::Protected) return awgNativeFailure(2258U);
    }
    return true;
}

[[nodiscard]] bool providerMatches(
    const HANDLE engine) noexcept
{
    FwpmOwnedMemory<FWPM_PROVIDER0> provider;
    const DWORD result = FwpmProviderGetByKey0(
            engine,
            &GuardProviderKey,
            provider.output());
    if (result != ERROR_SUCCESS) return awgNativeFailure(2010U, result);
    if (!provider.get()) return awgNativeFailure(2020U);

    return (provider.get()->flags ==
            FWPM_PROVIDER_FLAG_PERSISTENT &&
        provider.get()->serviceName != nullptr &&
        std::wcscmp(
            provider.get()->serviceName,
            L"DevourVpnAgent") == 0 &&
        sameBlob(
            provider.get()->providerData,
            ProviderMarker)) || awgNativeFailure(2020U);
}

[[nodiscard]] WindowsWfpGuardProviderStatus providerStatus(
    const HANDLE engine) noexcept
{
    FwpmOwnedMemory<FWPM_PROVIDER0> provider;
    const DWORD result = FwpmProviderGetByKey0(
        engine,
        &GuardProviderKey,
        provider.output());
    if (result == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) {
        return WindowsWfpGuardProviderStatus::Absent;
    }
    if (result != ERROR_SUCCESS || provider.get() == nullptr) {
        (void)awgNativeFailure(2010U, result);
        return WindowsWfpGuardProviderStatus::Error;
    }

    const bool disabled =
        (provider.get()->flags & FWPM_PROVIDER_FLAG_DISABLED) != 0U;
    const UINT32 expectedFlags = FWPM_PROVIDER_FLAG_PERSISTENT |
        (disabled ? FWPM_PROVIDER_FLAG_DISABLED : 0U);
    if (provider.get()->flags == expectedFlags &&
        provider.get()->serviceName != nullptr &&
        std::wcscmp(
            provider.get()->serviceName,
            L"DevourVpnAgent") == 0 &&
        sameBlob(provider.get()->providerData, ProviderMarker)) {
        return disabled
            ? WindowsWfpGuardProviderStatus::DisabledOwned
            : WindowsWfpGuardProviderStatus::ActiveOwned;
    }

    return WindowsWfpGuardProviderStatus::Foreign;
}

[[nodiscard]] bool subLayerMatches(
    const HANDLE engine) noexcept
{
    FwpmOwnedMemory<FWPM_SUBLAYER0> subLayer;
    const DWORD result = FwpmSubLayerGetByKey0(
            engine,
            &GuardSubLayerKey,
            subLayer.output());
    if (result != ERROR_SUCCESS) return awgNativeFailure(2012U, result);
    if (!subLayer.get()) return awgNativeFailure(2021U);

    return (subLayer.get()->flags ==
            FWPM_SUBLAYER_FLAG_PERSISTENT &&
        subLayer.get()->providerKey != nullptr &&
        sameGuid(
            *subLayer.get()->providerKey,
            GuardProviderKey) &&
        sameBlob(
            subLayer.get()->providerData,
            SubLayerMarker)) || awgNativeFailure(2021U);
}

[[nodiscard]] bool filterMatches(
    const HANDLE engine,
    const WindowsWfpGuardFilter& desired,
    const WireGuardEndpoint& endpoint,
    const bool allowDisabled = false,
    const bool allowDynamicLifetime = false,
    const bool diagnoseFailure = false) noexcept
{
    OwnedFwpmFilter expected(desired, endpoint);
    const GUID key = filterKey(desired);
    FwpmOwnedMemory<FWPM_FILTER0> actual;
    const DWORD result = FwpmFilterGetByKey0(
            engine,
            &key,
            actual.output());
    if (result != ERROR_SUCCESS || actual.get() == nullptr) {
        if (diagnoseFailure) (void)awgNativeFailure(2018U, result);
        return false;
    }
    if (sameFilter(*actual.get(), expected.get(), allowDisabled)) return true;
    if (!allowDynamicLifetime || !desired.persistent)
        return diagnoseFailure ? awgNativeFailure(2019U) : false;
    expected.get().flags = FWPM_FILTER_FLAG_NONE;
    const bool matches = sameFilter(*actual.get(), expected.get(), allowDisabled);
    return matches || (diagnoseFailure ? awgNativeFailure(2019U) : false);
}

[[nodiscard]] bool isCanonicalDesiredState(
    const WindowsWfpGuardDesiredState& desired)
{
    const auto canonical =
        makeWindowsWfpGuardDesiredState(
            desired.tunnels,
            desired.retainedLanRoutes,
            desired.globalGuardEnabled, desired.inverseMode, desired.inversePrefixes,
            desired.applicationsMode, desired.applications);
    return canonical.has_value() && *canonical == desired;
}

// Endpoint carried on a filter's tag. Global policy is not tied to any tunnel,
// so its tag must not vary with whichever tunnel happened to be added first —
// otherwise the block would look "changed" on every switch and be rewritten
// for no reason, which is exactly the churn that costs flows a
// reauthorization.
[[nodiscard]] WireGuardEndpoint filterTagEndpoint(
    const WindowsWfpGuardDesiredState& desired,
    const WindowsWfpGuardFilter& filter) noexcept
{
    if (windowsWfpGuardRoleScope(filter.role) ==
        WindowsWfpGuardFilterScope::Global) {
        return {};
    }
    for (const WindowsWfpGuardTunnel& tunnel : desired.tunnels) {
        if (tunnel.interfaceLuid == filter.scopeLuid) {
            return tunnel.endpoint;
        }
    }
    return {};
}

[[nodiscard]] std::optional<std::vector<GUID>> filterKeys(
    const std::span<const WindowsWfpGuardFilterIdentity> identities)
{
    try {
        std::vector<GUID> keys;
        keys.reserve(identities.size());
        for (const auto& identity : identities) {
            keys.push_back(filterKey(identity));
        }
        return keys;
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilterIdentity>>
filterIdentities(const std::span<const GUID> keys)
{
    try {
        std::vector<WindowsWfpGuardFilterIdentity> identities;
        identities.reserve(keys.size());
        for (const GUID& key : keys) {
            identities.push_back(filterIdentity(key));
        }
        return identities;
    } catch (...) {
        return std::nullopt;
    }
}

// Read the durable desired LAN policy from owned filters, not process memory.
// Tags alone are insufficient: each recovered block must exactly match its
// reconstructed key, condition, layer, weight, action and persistent flags.
[[nodiscard]] std::optional<std::vector<WireGuardIpPrefix>> readLanRoutes(
    const HANDLE engine,
    const std::span<const GUID> installed,
    const bool allowDisabledFilters = false)
{
    std::vector<WireGuardIpPrefix> routes;
    for (const auto& key : installed) {
        FwpmOwnedMemory<FWPM_FILTER0> actual;
        if (awgCheckedResult(2018U, FwpmFilterGetByKey0(engine, &key, actual.output())) != ERROR_SUCCESS ||
            actual.get() == nullptr) {
            return std::nullopt;
        }
        if (!hasOwnedTag(actual.get()->providerData)) {
            if (actual.get()->action.type == FWP_ACTION_PERMIT && actual.get()->providerKey &&
                sameGuid(*actual.get()->providerKey, GuardProviderKey) &&
                sameGuid(actual.get()->subLayerKey, GuardSubLayerKey)) continue;
            return std::nullopt;
        }
        const auto* tag = actual.get()->providerData.data;
        if (tag[5] != static_cast<std::uint8_t>(WindowsWfpGuardFilterRole::LanBlockIpv4)) {
            continue;
        }
        if (routes.size() >= MaximumOpenVpnLanRoutes) {
            return std::nullopt;
        }
        WireGuardIpPrefix prefix;
        prefix.prefixLength = tag[34];
        std::copy_n(tag + 36, 4U, prefix.address.bytes.begin());
        routes.push_back(prefix);
    }
    const auto canonical = makeWindowsWfpGuardDesiredState({}, routes);
    if (!canonical) {
        return std::nullopt;
    }
    for (const auto& filter : canonical->filters) {
        if (filter.role == WindowsWfpGuardFilterRole::LanBlockIpv4 &&
            !filterMatches(engine, filter, {}, allowDisabledFilters, true, true)) {
            return std::nullopt;
        }
    }
    return canonical->retainedLanRoutes;
}

[[nodiscard]] std::optional<bool> readGlobalGuardEnabled(
    const HANDLE engine, const std::span<const GUID> installed)
{
    bool enabled = false;
    for (const auto& key : installed) {
        FwpmOwnedMemory<FWPM_FILTER0> actual;
        if (awgCheckedResult(2018U, FwpmFilterGetByKey0(engine, &key, actual.output())) != ERROR_SUCCESS ||
            actual.get() == nullptr) {
            return std::nullopt;
        }
        if (!hasOwnedTag(actual.get()->providerData)) {
            if (actual.get()->action.type == FWP_ACTION_PERMIT && actual.get()->providerKey &&
                sameGuid(*actual.get()->providerKey, GuardProviderKey) &&
                sameGuid(actual.get()->subLayerKey, GuardSubLayerKey)) continue;
            return std::nullopt;
        }
        const auto role = static_cast<WindowsWfpGuardFilterRole>(
            actual.get()->providerData.data[5]);
        if (windowsWfpGuardRoleScope(role) == WindowsWfpGuardFilterScope::Global) {
            enabled = true;
        }
    }
    return enabled;
}

[[nodiscard]] std::optional<bool> readInversePolicyPresent(const HANDLE engine)
{
    const auto status = providerStatus(engine);
    if (status == WindowsWfpGuardProviderStatus::Absent) return false;
    if (status == WindowsWfpGuardProviderStatus::Foreign || status == WindowsWfpGuardProviderStatus::Error)
        return std::nullopt;
    std::vector<GUID> installed;
    bool recognised = false;
    if (!collectOwnedFilters(engine, installed, recognised) || !recognised) return std::nullopt;
    for (const auto& key : installed) {
        FwpmOwnedMemory<FWPM_FILTER0> actual;
        if (awgCheckedResult(2018U, FwpmFilterGetByKey0(engine, &key, actual.output())) != ERROR_SUCCESS ||
            !actual.get() || !hasOwnedTag(actual.get()->providerData)) return std::nullopt;
        if (isRetainedSplitRole(static_cast<WindowsWfpGuardFilterRole>(actual.get()->providerData.data[5]))) return true;
    }
    return false;
}

[[nodiscard]] std::optional<WindowsWfpGuardDesiredState> mergeRetainedPolicy(
    const WindowsWfpGuardDesiredState& requested,
    const std::vector<WireGuardIpPrefix>& retainedLanRoutes,
    const bool retainedGlobalGuard)
{
    if (!requested.retainedLanRoutes.empty() && !retainedLanRoutes.empty() &&
        requested.retainedLanRoutes != retainedLanRoutes) {
        return std::nullopt;
    }
    return makeWindowsWfpGuardDesiredState(requested.tunnels,
        retainedLanRoutes.empty() ? requested.retainedLanRoutes : retainedLanRoutes,
        !requested.inverseMode && (requested.globalGuardEnabled || retainedGlobalGuard),
        requested.inverseMode, requested.inversePrefixes, requested.applicationsMode, requested.applications);
}

class WindowsWfpReconciliationTransaction final
    : public IWindowsWfpReconciliationTransaction {
public:
    explicit WindowsWfpReconciliationTransaction(
        const HANDLE borrowedEngine = nullptr,
        const bool dynamic = false,
        const bool observeEitherLifetime = false,
        const std::atomic<bool>* interrupted = nullptr) noexcept
        : borrowedEngine_(borrowedEngine), dynamic_(dynamic),
          observeEitherLifetime_(observeEitherLifetime), interrupted_(interrupted) {}

    [[nodiscard]] bool open() noexcept
    {
        return (borrowedEngine_ != nullptr || engine_.open()) &&
            securityDescriptor_.create();
    }

    [[nodiscard]] bool begin() noexcept override
    {
        try {
            transaction_ = std::make_unique<Transaction>(handle());
        } catch (...) {
            return false;
        }
        return transaction_->begin();
    }

    [[nodiscard]] WindowsWfpGuardProviderStatus providerStatus()
        noexcept override
    {
        return devour::agent::providerStatus(handle());
    }

    [[nodiscard]] bool subLayerIsOwned() noexcept override
    {
        return devour::agent::subLayerIsOwned(handle());
    }

    [[nodiscard]] bool collectOwnedFilters(
        std::vector<WindowsWfpGuardFilterIdentity>& identities,
        bool& allRecognised) noexcept override
    {
        std::vector<GUID> keys;
        if (!devour::agent::collectOwnedFilters(
                handle(), keys, allRecognised)) {
            return false;
        }
        const auto converted = filterIdentities(keys);
        if (!converted) {
            return false;
        }
        identities = *converted;
        return true;
    }

    [[nodiscard]] std::optional<std::vector<WireGuardIpPrefix>>
    readLanRoutes(
        const std::span<const WindowsWfpGuardFilterIdentity> installed,
        const bool allowDisabledFilters)
        noexcept override
    {
        const auto keys = filterKeys(installed);
        return keys ? devour::agent::readLanRoutes(
                          handle(), *keys, allowDisabledFilters)
                    : std::nullopt;
    }

    [[nodiscard]] std::optional<bool> readGlobalGuardEnabled(
        const std::span<const WindowsWfpGuardFilterIdentity> installed)
        noexcept override
    {
        const auto keys = filterKeys(installed);
        return keys ? devour::agent::readGlobalGuardEnabled(handle(), *keys)
                    : std::nullopt;
    }

    [[nodiscard]] bool addProviderAndSubLayer() noexcept override
    {
        if (dynamic_) return providerMatches(handle()) && subLayerMatches(handle());
        return devour::agent::addProviderAndSubLayer(
            handle(),
            securityDescriptor_.get());
    }

    [[nodiscard]] bool deleteFilters(
        const std::span<const WindowsWfpGuardFilterIdentity> identities)
        noexcept override
    {
        const auto keys = filterKeys(identities);
        return keys && devour::agent::deleteFilters(handle(), *keys);
    }

    [[nodiscard]] bool deleteSubLayer() noexcept override
    {
        const DWORD result = ignoredMissingSubLayer(
            FwpmSubLayerDeleteByKey0(handle(), &GuardSubLayerKey));
        if (result != ERROR_SUCCESS) {
            recordWfpGuardFailure(
                WindowsWfpGuardDiagnosticOperation::DeleteSubLayer,
                result);
            return false;
        }
        return true;
    }

    [[nodiscard]] bool deleteProvider() noexcept override
    {
        const DWORD result = ignoredMissingProvider(
            FwpmProviderDeleteByKey0(handle(), &GuardProviderKey));
        if (result != ERROR_SUCCESS) {
            recordWfpGuardFailure(
                WindowsWfpGuardDiagnosticOperation::DeleteProvider,
                result);
            return false;
        }
        return true;
    }

    [[nodiscard]] bool filterMatches(
        const WindowsWfpGuardFilter& desired,
        const WireGuardEndpoint& endpoint) noexcept override
    {
        return devour::agent::filterMatches(
            handle(), windowsWfpGuardFilterForLifetime(desired, !dynamic_), endpoint,
            false, observeEitherLifetime_, observeEitherLifetime_);
    }

    [[nodiscard]] bool deleteFilter(
        const WindowsWfpGuardFilterIdentity identity) noexcept override
    {
        return deleteFilters(std::span<const WindowsWfpGuardFilterIdentity>(
            &identity, 1U));
    }

    [[nodiscard]] bool addFilter(
        const WindowsWfpGuardFilter& desired,
        const WireGuardEndpoint& endpoint) noexcept override
    {
        const auto projected = windowsWfpGuardFilterForLifetime(desired, !dynamic_);
        OwnedFwpmFilter value(projected, endpoint);
        const DWORD result = FwpmFilterAdd0(
            handle(),
            &value.get(),
            securityDescriptor_.get(),
            nullptr);
        if (result != ERROR_SUCCESS) {
            // Which filter Windows refused, in the fixed diagnostic schema:
            // count = filter role, protocol = address family (4/6),
            // retry_attempt = condition count, epoch = weight.
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Operation, static_cast<std::uint64_t>(
                    WindowsWfpGuardDiagnosticOperation::AddFilter)},
                {diagnostics::Field::GuardError, static_cast<std::uint64_t>(result)},
                {diagnostics::Field::Count, static_cast<std::uint64_t>(desired.role)},
                {diagnostics::Field::Protocol,
                    desired.family == WireGuardAddressFamily::Ipv4 ? 4U : 6U},
                {diagnostics::Field::RetryAttempt,
                    static_cast<std::uint64_t>(value.get().numFilterConditions)},
                {diagnostics::Field::Epoch, static_cast<std::uint64_t>(desired.weight)},
            });
            return awgNativeFailure(2102U, result);
        }
        return true;
    }

    [[nodiscard]] bool commit() noexcept override
    {
        return transaction_ != nullptr && transaction_->commit();
    }

    [[nodiscard]] bool blockingInterrupted() const noexcept override
    { return interrupted_ && interrupted_->load(std::memory_order_acquire); }

    [[nodiscard]] bool removeInterruptedBlocks() noexcept override
    { return removeInterruptedOwnedBlocks(); }

private:
    [[nodiscard]] HANDLE handle() const noexcept
    { return borrowedEngine_ != nullptr ? borrowedEngine_ : engine_.get(); }
    HANDLE borrowedEngine_{nullptr};
    bool dynamic_{false};
    bool observeEitherLifetime_{false};
    const std::atomic<bool>* interrupted_{nullptr};
    EngineHandle engine_;
    SecurityDescriptor securityDescriptor_;
    std::unique_ptr<Transaction> transaction_;
};

// A mode change crosses two BFE session lifetimes. BFE forbids deleting static
// objects through a dynamic session, and a transaction cannot span sessions.
// Mirror the complete policy during that short handoff in a separate *dynamic*
// sublayer, including its exact tunnel/endpoint permits. It contains no
// persistent object and is removed by RPC rundown even after TerminateProcess.
// Random keys and a separate sublayer keep ordinary ownership reconciliation
// from confusing the temporary barrier with durable policy or foreign filters.
class LifetimeTransitionGuard {
public:
    [[nodiscard]] bool arm(const WindowsWfpGuardDesiredState& desired,
        const std::span<const WindowsWfpGuardFilter> coexistence = {},
        const std::atomic<bool>* interrupted = nullptr) noexcept
    {
        const auto cancelled = [interrupted]() noexcept {
            return interrupted && interrupted->load(std::memory_order_acquire);
        };
        if (cancelled()) return false;
        if (desired.filters.empty()) return true;
        if (!engine_.open(true) || !security_.create() ||
            awgCheckedResult(2024U, static_cast<DWORD>(CoCreateGuid(&provider_))) != ERROR_SUCCESS ||
            awgCheckedResult(2024U, static_cast<DWORD>(CoCreateGuid(&subLayer_))) != ERROR_SUCCESS) return false;
        Transaction transaction(engine_.get());
        if (!transaction.begin()) return false;
        FWPM_PROVIDER0 provider{};
        provider.providerKey = provider_;
        provider.displayData.name = const_cast<wchar_t*>(L"Devour mode transition");
        provider.providerData = {static_cast<UINT32>(TransitionMarker.size()),
            const_cast<UINT8*>(TransitionMarker.data())};
        if (awgCheckedResult(2103U, FwpmProviderAdd0(engine_.get(), &provider, security_.get())) != ERROR_SUCCESS) return false;
        FWPM_SUBLAYER0 subLayer{};
        subLayer.subLayerKey = subLayer_;
        subLayer.providerKey = &provider_;
        subLayer.providerData = {static_cast<UINT32>(TransitionMarker.size()),
            const_cast<UINT8*>(TransitionMarker.data())};
        subLayer.displayData.name = const_cast<wchar_t*>(L"Devour mode transition");
        subLayer.weight = 0xffffU;
        if (awgCheckedResult(2104U, FwpmSubLayerAdd0(engine_.get(), &subLayer, security_.get())) != ERROR_SUCCESS)
            return false;
        for (const auto& filter : desired.filters) {
            OwnedFwpmFilter shadow(filter, filterTagEndpoint(desired, filter));
            auto& value = shadow.get();
            if (awgCheckedResult(2024U, static_cast<DWORD>(CoCreateGuid(&value.filterKey))) != ERROR_SUCCESS) return false;
            value.displayData.name = const_cast<wchar_t*>(L"Devour mode transition");
            value.subLayerKey = subLayer_;
            value.providerKey = &provider_;
            value.providerData = {static_cast<UINT32>(TransitionMarker.size()),
                const_cast<UINT8*>(TransitionMarker.data())};
            value.flags = FWPM_FILTER_FLAG_NONE;
            if (awgCheckedResult(2102U, FwpmFilterAdd0(engine_.get(), &value, security_.get(), nullptr)) != ERROR_SUCCESS)
                return false;
        }
        for (const auto& filter : coexistence) {
            OwnedFwpmFilter shadow(filter, {});
            auto& value = shadow.get();
            if (awgCheckedResult(2024U, static_cast<DWORD>(CoCreateGuid(&value.filterKey))) != ERROR_SUCCESS) return false;
            value.subLayerKey = subLayer_;
            value.providerKey = &provider_;
            value.providerData = {static_cast<UINT32>(TransitionMarker.size()),
                const_cast<UINT8*>(TransitionMarker.data())};
            value.flags = FWPM_FILTER_FLAG_NONE;
            if (awgCheckedResult(2102U, FwpmFilterAdd0(engine_.get(), &value, security_.get(), nullptr)) != ERROR_SUCCESS)
                return false;
        }
        if (cancelled() || !transaction.commit()) return false;
        // A hung native commit may return after the emergency sweep. Its
        // temporary barrier must not outlive that interruption either.
        if (cancelled()) { (void)engine_.close(); return false; }
        return true;
    }
private:
    EngineHandle engine_;
    SecurityDescriptor security_;
    GUID provider_{};
    GUID subLayer_{};
};

[[nodiscard]] std::optional<WindowsWfpGuardDesiredState> readMergedDesired(
    const HANDLE engine, const WindowsWfpGuardDesiredState& requested)
{
    const auto status = providerStatus(engine);
    if (status == WindowsWfpGuardProviderStatus::Foreign ||
        status == WindowsWfpGuardProviderStatus::Error || !subLayerIsOwned(engine))
        return std::nullopt;
    std::vector<GUID> installed;
    if (!collectExactlyOwnedPolicyFilters(engine, installed)) return std::nullopt;
    const auto retained = readLanRoutes(engine, installed,
        status == WindowsWfpGuardProviderStatus::DisabledOwned);
    const auto global = readGlobalGuardEnabled(engine, installed);
    return retained && global ? mergeRetainedPolicy(requested, *retained, *global)
                              : std::nullopt;
}

struct WindowsOwnedPolicyRollbackImage {
    std::vector<std::unique_ptr<FwpmOwnedMemory<FWPM_FILTER0>>> filters;
    bool captured{false};
};

[[nodiscard]] bool eraseFiltersAndPrepareMetadata(
    const HANDLE engine, const bool staticSession, PSECURITY_DESCRIPTOR security,
    WindowsOwnedPolicyRollbackImage* rollback = nullptr)
{
    Transaction transaction(engine);
    if (!transaction.begin()) return false;
    const auto status = providerStatus(engine);
    std::vector<GUID> installed;
    if (status == WindowsWfpGuardProviderStatus::Foreign ||
        status == WindowsWfpGuardProviderStatus::Error || !subLayerIsOwned(engine) ||
        !collectExactlyOwnedPolicyFilters(engine, installed)) return false;
    if (rollback) {
        // Capture exact native bytes in the same transaction that removes
        // them. The memory owns every nested condition/blob until rollback.
        rollback->filters.clear();
        rollback->filters.reserve(installed.size());
        for (const auto& key : installed) {
            auto filter = std::make_unique<FwpmOwnedMemory<FWPM_FILTER0>>();
            if (awgCheckedResult(2018U, FwpmFilterGetByKey0(engine, &key, filter->output())) != ERROR_SUCCESS || !filter->get()) return false;
            rollback->filters.push_back(std::move(filter));
        }
        rollback->captured = true;
    }
    if (!deleteFilters(engine, installed)) return false;
    if (staticSession) {
        if (status == WindowsWfpGuardProviderStatus::DisabledOwned &&
            (awgCheckedResult(2105U, ignoredMissingSubLayer(FwpmSubLayerDeleteByKey0(engine, &GuardSubLayerKey))) != ERROR_SUCCESS ||
             awgCheckedResult(2106U, ignoredMissingProvider(FwpmProviderDeleteByKey0(engine, &GuardProviderKey))) != ERROR_SUCCESS))
            return false;
        if (!addProviderAndSubLayer(engine, security)) return false;
    }
    return transaction.commit();
}

[[nodiscard]] bool restoreWindowsOwnedPolicyRollbackImage(const HANDLE engine,
    const WindowsOwnedPolicyRollbackImage& rollback, const std::atomic<bool>& interrupted) noexcept
{
    try {
        if (!rollback.captured || interrupted.load(std::memory_order_acquire)) return false;
        SecurityDescriptor security;
        Transaction transaction(engine);
        if (!security.create() || !transaction.begin() || !providerIsOwned(engine) || !subLayerIsOwned(engine) ||
            !addProviderAndSubLayer(engine, security.get())) return false;
        std::vector<GUID> installed;
        if (!collectExactlyOwnedPolicyFilters(engine, installed) || !deleteFilters(engine, installed)) return false;
        for (const auto& original : rollback.filters) {
            auto filter = *original->get();
            filter.filterId = 0U;
            filter.effectiveWeight = {};
            filter.reserved = nullptr;
            filter.rawContext = 0U;
            if (awgCheckedResult(2102U, FwpmFilterAdd0(engine, &filter, security.get(), nullptr)) != ERROR_SUCCESS) return false;
        }
        if (interrupted.load(std::memory_order_acquire) || !transaction.commit()) return false;
        if (!interrupted.load(std::memory_order_acquire)) return true;
        (void)removeInterruptedOwnedBlocks();
        return false;
    } catch (...) { return false; }
}

} // namespace

bool detail::windowsWfpOwnedBlockSweepIncludesRole(
    const WindowsWfpGuardFilterRole role, const bool includeRetainedSplit) noexcept
{
    return includeRetainedSplit || (!isRetainedSplitRole(role) &&
        (!isRoutingRuleRole(role) || isRoutingRulePermit(role)));
}

FWPM_FILTER_ENUM_TEMPLATE0 detail::windowsWfpOwnedBlockSweepEnumeration(
    const GUID& layer, const bool removeStalePermits, const bool unrecognisedOnly) noexcept
{
    FWPM_FILTER_ENUM_TEMPLATE0 request{};
    request.layerKey = layer;
    request.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
    request.flags = filterEnumerationFlags();
    // WFP action masks omit the common terminating flag. The ordinary path
    // also accepts private-provider transition blocks, so it stays unscoped.
    request.actionMask = (FWP_ACTION_BLOCK & ~FWP_ACTION_FLAG_TERMINATING) |
        (removeStalePermits ? (FWP_ACTION_PERMIT & ~FWP_ACTION_FLAG_TERMINATING) : 0U);
    request.providerKey = unrecognisedOnly ? const_cast<GUID*>(&GuardProviderKey) : nullptr;
    return request;
}

struct WindowsSystemWfpNativeApi::State {
    std::mutex mutex;
    // Owner tags are numeric diagnostics, never thread/owner identity.
    // 1 notification, 2 mutation/metadata, 3 policy observation,
    // 4 exact observation, 5 BLOCK-debt proof, 6 stopped-owner cleanup.
    std::atomic<unsigned> leaseOwner{0U};
    // Numeric sub-operation only: 1 direct-LAN refresh, 2 coexistence refresh,
    // 3 coexistence failure opening. Zero means no notification owns State.
    std::atomic<unsigned> notificationStage{0U};
    struct LeaseOwner {
        State& state;
        LeaseOwner(State& value, const unsigned tag) noexcept : state(value)
        {
            state.leaseOwner.store(tag, std::memory_order_release);
            // Only the two policy observers may leave an earlier proof valid.
            if (tag != 3U && tag != 4U) state.observationReuse.clear();
        }
        ~LeaseOwner() { state.leaseOwner.store(0U, std::memory_order_release); }
    };
    // Shared by periodic status polls only; see WindowsPeriodicObservationScope.
    WindowsWfpObservationReuse observationReuse;
    // Keeps earlier proofs only while every newer observation agrees with them.
    struct ObservationProof {
        State& state;
        const std::uint64_t epoch;
        const WindowsWfpObservationReuse::Clock::time_point started{WindowsWfpObservationReuse::Clock::now()};
        const bool reusable;
        bool proved{false};

        explicit ObservationProof(State& value) noexcept
            : state(value), epoch(value.blockingInterruptionEpoch.load(std::memory_order_acquire)),
              reusable(!value.isolatedCoexistence && !value.retainedLifetimeTransition &&
                  !value.blockingInterrupted.load(std::memory_order_acquire)) { }
        ~ObservationProof() { if (!proved) state.observationReuse.clear(); }
        ObservationProof(const ObservationProof&) = delete;
        ObservationProof& operator=(const ObservationProof&) = delete;
        [[nodiscard]] bool mayReuse() const noexcept
        { return reusable && WindowsPeriodicObservationScope::active(); }
    };
    std::shared_ptr<IWindowsWfpOwnedBlockProof> isolatedProof;
    std::shared_ptr<IWindowsWfpCoexistenceTestApi> isolatedCoexistence;
    // Numeric reason of the last refused reconcile(); diagnostics only.
    std::uint32_t reconcileRefusal{0U};
    EngineHandle dynamicEngine;
    bool persistent{false};
    bool sessionOnlyPolicyLifetime{false};
    bool requestedPersistent{false};
    bool protectionRequested{false};
    std::atomic<bool> blockingInterrupted{false};
    std::atomic<std::uint64_t> blockingInterruptionEpoch{0U};
    std::atomic<unsigned> blockingInterruptionsInFlight{0U};
    std::atomic<bool> authorityReconciliationDeferred{false};
    enum class CoexistenceProjection { Published, Opening, Open };
    CoexistenceProjection coexistenceProjection{CoexistenceProjection::Published};
    std::optional<WindowsWfpGuardDesiredState> lastDesired;
    bool routingFiltersDirty{false};
    std::unique_ptr<LifetimeTransitionGuard> retainedLifetimeTransition;
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids;
    CoexistencePermitSession coexistence;
    std::vector<WindowsForeignVpnRememberedEndpoint> rememberedOpenVpnEndpoints;
    bool openVpnReconnectWaitCompleted{false};
    [[nodiscard]] bool closeCoexistence() noexcept
    {
        // These bounded tuples are observations, not installed authority.
        // Keep them across Stop/Off so an OpenVPN reconnect still bound to a
        // vanished Devour address can reconnect next time. Every reuse checks
        // exact foreign adapter identity, signature and the physical route.
        const bool closed = coexistence.close();
        if (closed) openVpnReconnectWaitCompleted = false;
        return closed;
    }
    CoexistencePermitSession directLan;
    CoexistencePermitSession applicationDns{true};
    // This lease is deliberately separate from State::mutex and the ordinary
    // kill-switch container. NoBlocking recovery cannot erase connected DNS
    // protection or count these narrow filters as whole-machine BLOCK debt.
    std::mutex tunnelDnsMutex;
    CoexistencePermitSession tunnelDns{false, true};
    CoexistencePermitSession tunnelIpv6{false, true};
    CoexistencePermitSession standbyProbePermits;
    CoexistencePermitSession standbyProbeIsolation{false, true};
    std::vector<StandbyProbeFilters> standbyProbes;
    std::vector<WindowsWfpGuardFilter> tunnelDnsBase;
    std::vector<WindowsWfpGuardFilter> tunnelDnsLanPermits;
    struct LanDnsAuthorization {
        WindowsLanDnsBinding binding;
        std::vector<WindowsWfpLanDnsCaller> callers;
    };
    std::optional<LanDnsAuthorization> lanDnsBinding;

    [[nodiscard]] std::vector<WindowsWfpGuardFilter> withDnsExceptions(
        std::vector<WindowsWfpGuardFilter> filters, std::span<const StandbyProbeFilters> probes,
        std::span<const WindowsWfpGuardFilter> lanPermits) const
    {
        // With no connected DNS block, there is nothing to exempt here.
        if (!filters.empty()) {
            for (const auto& probe : probes)
                filters.insert(filters.end(), probe.dnsPermits.begin(), probe.dnsPermits.end());
            filters.insert(filters.end(), lanPermits.begin(), lanPermits.end());
        }
        return filters;
    }

    [[nodiscard]] bool applyStandbyProbeFilters(const std::span<const StandbyProbeFilters> probes,
        const bool adding)
    {
        std::vector<WindowsWfpGuardFilter> isolation, permits;
        for (const auto& probe : probes) {
            isolation.insert(isolation.end(), probe.isolation.begin(), probe.isolation.end());
            permits.insert(permits.end(), probe.permits.begin(), probe.permits.end());
        }
        if (adding && standbyProbePermits.filters().empty()) {
            EngineHandle metadata;
            SecurityDescriptor security;
            if (!metadata.open() || !security.create()) return false;
            Transaction transaction(metadata.get());
            if (!transaction.begin() || !providerIsOwned(metadata.get()) || !subLayerIsOwned(metadata.get()) ||
                !addProviderAndSubLayer(metadata.get(), security.get()) || !transaction.commit()) return false;
        }
        // Restrict the interface before a route can be installed. Remove its
        // permits before isolation; callers withdraw the routes first.
        if (adding && !standbyProbeIsolation.replace(isolation, {})) return false;
        if (!standbyProbePermits.replace(permits, {}) ||
            !tunnelDns.replace(withDnsExceptions(tunnelDnsBase, probes, tunnelDnsLanPermits), {})) return false;
        return adding || standbyProbeIsolation.replace(isolation, {});
    }
    std::optional<WireGuardEndpoint> directLanEndpoint;
    bool directLanChoiceUnavailable{false};
    bool directLanSnapshotUnavailable{false};
    HANDLE routeNotification{nullptr};
    HANDLE interfaceNotification{nullptr};
    HANDLE addressNotification{nullptr};
    WindowsForeignVpnInventoryError coexistenceError{WindowsForeignVpnInventoryError::None};
    WindowsForeignVpnInventoryError reportedCoexistenceError{WindowsForeignVpnInventoryError::None};
    WindowsForeignVpnInventoryDetail coexistenceDetail;
    WindowsForeignVpnInventoryDetail reportedCoexistenceDetail;

    [[nodiscard]] WindowsWfpOwnedBlockObservation observeOwnedBlockDebtLocked() noexcept
    {
        if (isolatedProof) return isolatedProof->observeOwnedBlockDebt();
        try {
            EngineHandle engine;
            if (!engine.open()) return WindowsWfpOwnedBlockObservation::Unknown;
            Transaction proof(engine.get());
            std::vector<GUID> blocks;
            if (!proof.begin() || !collectExactlyOwnedBlocks(engine.get(), blocks, true, false, {}, false,
                    blockingInterrupted.load(std::memory_order_acquire)))
                return WindowsWfpOwnedBlockObservation::Unknown;
            return blocks.empty() ? WindowsWfpOwnedBlockObservation::Absent : WindowsWfpOwnedBlockObservation::Present;
        } catch (...) { return WindowsWfpOwnedBlockObservation::Unknown; }
    }

    [[nodiscard]] std::vector<GUID> livePermitKeys(const HANDLE engine) const
    {
        std::vector<GUID> keys;
        const auto rebuilt = routingFiltersDirty ? canonicalLastDesired() : std::nullopt;
        const auto& desired = routingFiltersDirty ? rebuilt : lastDesired;
        if (!desired) return keys;
        for (const auto& filter : desired->filters) {
            if (filter.action == WindowsWfpGuardAction::Permit && filterMatches(engine,
                    windowsWfpGuardFilterForLifetime(filter, persistent), filterTagEndpoint(*desired, filter)))
                keys.push_back(filterKey(filter));
        }
        return keys;
    }

    [[nodiscard]] std::optional<WindowsWfpGuardDesiredState> canonicalLastDesired() const
    {
        if (!lastDesired || !routingFiltersDirty) return lastDesired;
        // Incremental DNS updates change the tunnel selectors and publish
        // exact filter deltas. Reconstruct the full image only for readers
        // doing a full transition, cleanup, or rollback.
        return makeWindowsWfpGuardDesiredState(lastDesired->tunnels, lastDesired->retainedLanRoutes,
            lastDesired->globalGuardEnabled, lastDesired->inverseMode, lastDesired->inversePrefixes,
            lastDesired->applicationsMode, lastDesired->applications);
    }

    void forgetProjection() noexcept
    {
        observationReuse.clear();
        lastDesired.reset();
        routingFiltersDirty = false;
        coexistenceProjection = CoexistenceProjection::Published;
    }

    void reportCoexistenceError() noexcept
    {
        if (coexistenceError != WindowsForeignVpnInventoryError::None)
            (void)awgNativeFailure(2200U + static_cast<std::uint32_t>(coexistenceError));
        if (coexistenceError != WindowsForeignVpnInventoryError::None &&
            (coexistenceError != reportedCoexistenceError || coexistenceDetail != reportedCoexistenceDetail ||
                diagnostics::currentRequestTrace.correlation != 0U || diagnostics::currentRequestTrace.correlationHigh != 0U))
            recordWfpGuardFailure(WindowsWfpGuardDiagnosticOperation::ForeignVpnCoexistence,
                0x52500000U + static_cast<DWORD>(coexistenceError), coexistenceDetail);
        reportedCoexistenceError = coexistenceError;
        reportedCoexistenceDetail = coexistenceDetail;
    }

    [[nodiscard]] bool reportCoexistencePublicationFailure(const std::uint32_t stage) noexcept
    {
        const auto native = windowsManagedAwgDiagnosticDetail();
        auto detail = (stage == 3U || stage == 4U) ? coexistence.failure()
            : WindowsWfpCoexistencePublicationDetail{};
        if (detail.operation == 0U) {
            detail.operation = static_cast<std::uint32_t>(native.step);
            detail.status = native.status;
            (void)recordCoexistencePublicationFailure(detail, detail.operation, detail.status);
        }
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 25U},
            {diagnostics::Field::Configured, stage},
            {diagnostics::Field::ApiError, detail.operation},
            {diagnostics::Field::SystemError, detail.status}, {diagnostics::Field::Success, 0U},
            {diagnostics::Field::Count, detail.filterOrdinal}, {diagnostics::Field::GuardError, detail.conditionKinds},
            {diagnostics::Field::PrefixLength, detail.conditionCount}, {diagnostics::Field::RouteReason, detail.role},
            {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
        return false;
    }

    ~State()
    {
        // Cancellation waits for callbacks; never hold mutex while cancelling.
        if (routeNotification) (void)CancelMibChangeNotify2(routeNotification);
        if (interfaceNotification) (void)CancelMibChangeNotify2(interfaceNotification);
        if (addressNotification) (void)CancelMibChangeNotify2(addressNotification);
    }

    [[nodiscard]] bool refreshDirectLan(const WindowsWfpGuardDesiredState* requested = nullptr)
    {
        const auto* desired = requested ? requested : lastDesired ? &*lastDesired : nullptr;
        const bool routing = desired && hasRoutingRules(desired->tunnels);
        auto endpoint = directLanEndpoint;
        bool routedPrivate = false;
        bool routingNoBlocking = false;
        if (routing) {
            endpoint.reset();
            for (const auto& tunnel : desired->tunnels) {
                if (tunnel.routingRulesActive && !tunnel.endpointOnly &&
                    (tunnel.routingNoBlocking || tunnel.routingLanAccess)) {
                    endpoint = tunnel.endpoint;
                    routedPrivate = tunnel.routingLanAccess;
                    routingNoBlocking = tunnel.routingNoBlocking;
                    break;
                }
            }
        }
        if (!endpoint && !lanDnsBinding) {
            directLanSnapshotUnavailable = false;
            return directLan.close();
        }
        // The fixed Xray endpoint lease precedes the payload guard. The
        // selected full-tunnel LAN complement can therefore authorize the
        // same positively observed physical on-link subnets as native rules.
        const bool captureLan = endpoint && desired && std::ranges::any_of(desired->tunnels, [&](const auto& leg) {
            return leg.endpointOnly && leg.endpoint == *endpoint &&
                (leg.interfaceLuid == windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality,
                    WindowsUserspaceSlot::Primary).endpointLeaseKey ||
                 leg.interfaceLuid == windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality,
                    WindowsUserspaceSlot::Reserve).endpointLeaseKey);
        });
        const auto policy = endpoint
            ? readWindowsDirectLanPolicyForEndpoint(*endpoint, excludedAdapterGuids, routing || captureLan)
            : std::nullopt;
        auto permits = !endpoint ? std::optional<std::vector<WindowsWfpGuardFilter>>{std::in_place}
            : policy ? makeWindowsWfpDirectLanPermits(*policy, routing || captureLan, routedPrivate || captureLan)
                     : std::nullopt;
        if (!permits) {
            directLanSnapshotUnavailable = true;
            (void)directLan.close(); // A stale subnet must never stay permitted.
            return false;
        }
        if (lanDnsBinding && (!policy || lanDnsBinding->binding.interfaceLuid == policy->underlayLuid) &&
            (!routing || routingNoBlocking || routedPrivate)) {
            auto allowed = lanDnsBinding->binding;
            if (routing) {
                // The explicit physical Proxy block shares logical priority 18.
                // Preserve it by omitting the exact LAN exception for that IP.
                std::erase_if(allowed.servers, [&](const auto& server) {
                    return std::ranges::any_of(desired->tunnels, [&](const auto& tunnel) {
                        return !tunnel.routingNoBlocking && std::ranges::any_of(tunnel.routingProxy, [&](const auto& prefix) {
                            return server.family == prefix.address.family &&
                                direct_lan_detail::network(server, prefix.prefixLength) == prefix;
                        });
                    });
                });
            }
            if (!allowed.servers.empty()) {
                const auto dns = makeWindowsWfpLanDnsPermits(allowed, lanDnsBinding->callers);
                if (!dns) return false;
                permits->insert(permits->end(), dns->begin(), dns->end());
            }
        }
        if (*permits == directLan.filters()) {
            directLanSnapshotUnavailable = !directLan.observe();
            if (directLanSnapshotUnavailable) (void)directLan.close();
            return !directLanSnapshotUnavailable;
        }
        if (!permits->empty()) {
            directLanSnapshotUnavailable = true;
            EngineHandle metadata;
            SecurityDescriptor security;
            if (!metadata.open() || !security.create()) { (void)directLan.close(); return false; }
            Transaction transaction(metadata.get());
            if (!transaction.begin() || !providerIsOwned(metadata.get()) || !subLayerIsOwned(metadata.get()) ||
                !addProviderAndSubLayer(metadata.get(), security.get()) || !transaction.commit()) {
                (void)directLan.close(); return false;
            }
        }
        directLanSnapshotUnavailable = !directLan.replace(*permits, {});
        if (directLanSnapshotUnavailable) (void)directLan.close();
        return !directLanSnapshotUnavailable;
    }

    [[nodiscard]] bool refreshApplicationDns(const WindowsWfpGuardDesiredState& desired)
    {
        if (desired.applicationsMode != SplitTunnelMode::Exclude) return applicationDns.close();
        const auto policy = readWindowsApplicationDnsPolicy(excludedAdapterGuids);
        const auto permits = policy ? makeWindowsApplicationDnsPermits(*policy) : std::nullopt;
        if (!permits) {
            (void)awgNativeFailure(2206U);
            (void)applicationDns.close(); return false;
        }
        if (*permits == applicationDns.filters()) {
            if (applicationDns.observe()) return true;
            (void)applicationDns.close();
            return false;
        }
        if (!permits->empty()) {
            EngineHandle metadata;
            SecurityDescriptor security;
            if (!metadata.open() || !security.create()) { (void)applicationDns.close(); return false; }
            Transaction transaction(metadata.get());
            if (!transaction.begin() || !providerIsOwned(metadata.get()) || !subLayerIsOwned(metadata.get()) ||
                !addProviderAndSubLayer(metadata.get(), security.get()) || !transaction.commit()) {
                (void)applicationDns.close(); return false;
            }
        }
        if (applicationDns.replace(*permits, {})) return true;
        (void)applicationDns.close();
        return false;
    }

    [[nodiscard]] bool releaseOwnedBlocksForCoexistence() noexcept
    {
        try {
            EngineHandle engine;
            if (!engine.open()) return false;
            Transaction release(engine.get());
            std::vector<GUID> blocks;
            if (!release.begin() || !collectExactlyOwnedBlocks(engine.get(), blocks, false) ||
                !deleteFilters(engine.get(), blocks) || !release.commit()) return false;
            coexistenceProjection = CoexistenceProjection::Open;
            return true;
        } catch (...) { return false; }
    }

    [[nodiscard]] bool refreshCoexistence(const WindowsWfpGuardDesiredState& desired)
    {
        if (isolatedCoexistence) {
            coexistenceError = isolatedCoexistence->refreshCoexistence(desired);
            return coexistenceError == WindowsForeignVpnInventoryError::None;
        }
        if (!refreshApplicationDns(desired)) return false;
        if (hasRoutingRules(desired.tunnels)) {
            // Verified on-link permits are lower priority than any explicit
            // routing-rule Proxy or Block. Foreign split permits stay closed.
            if (!refreshDirectLan(&desired) && !directLan.close()) return false;
            return closeCoexistence();
        }
        if (lastDesired && hasRoutingRules(lastDesired->tunnels) &&
            !refreshDirectLan(&desired) && !directLan.close()) return false;
        if (desired.inverseMode && desired.applicationsMode == SplitTunnelMode::Off) {
            directLanEndpoint.reset();
            return directLan.close() && closeCoexistence();
        }
        if (!windowsWfpGuardNeedsForeignVpnInventory(desired)) return closeCoexistence();
        std::vector<std::uint64_t> ownedLuids;
        for (const auto& tunnel : desired.tunnels) ownedLuids.push_back(tunnel.interfaceLuid);
        auto transportConfiguration = windowsWfpForeignVpnTransportConfiguration(desired, &rememberedOpenVpnEndpoints);
        if (openVpnReconnectWaitCompleted) transportConfiguration.reconnectWaitBudgetMs = 0U;
        transportConfiguration.reconnectCancelled = [this] { return blockingInterrupted.load(std::memory_order_acquire); };
        transportConfiguration.observer = [](const WindowsForeignVpnProofObservation& proof) {
            diagnostics::record(diagnostics::Event::AgentCommandResult, {
                {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 23U},
                {diagnostics::Field::ApiError, proof.step}, {diagnostics::Field::SystemError, proof.status},
                {diagnostics::Field::Success, proof.accepted ? 1U : 0U},
                {diagnostics::Field::Configured, proof.signer == L"OpenVPN Inc." ? 1U : proof.signer.empty() ? 0U : 2U},
                {diagnostics::Field::InterfaceLuid, proof.interfaceLuid},
                {diagnostics::Field::Count, proof.processId}, {diagnostics::Field::Ready, proof.parentProcessId},
                {diagnostics::Field::Protocol, proof.ipProtocol},
                {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
                {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
                {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
            });
        };
        const auto inventory = readWindowsForeignVpnInventory(excludedAdapterGuids, ownedLuids, &coexistenceError, transportConfiguration, &coexistenceDetail,
            windowsWfpForeignVpnInventoryPolicy(desired));
        if (!inventory) {
            // Refuse publication/health without disrupting the neighbour's
            // last verified socket. Retained payload permits cover only the
            // exact LAN destinations; a new public route cannot match them.
            reportCoexistenceError(); return false;
        }
        openVpnReconnectWaitCompleted = windowsForeignVpnInventoryHasReconnect(*inventory);
        std::vector<std::uint8_t> systemApplication;
        std::vector<WindowsWfpForeignApplication> openVpnApplications;
        std::vector<WindowsForeignVpnOuterTransport> requiredOpenVpnApplications;
        std::vector<std::shared_ptr<void>> pinnedFiles;
        if (std::ranges::any_of(inventory->splitVpns, [](const auto& vpn) {
                return std::ranges::any_of(vpn.outerTransports, [](const auto& outer) {
                    return outer.proof != WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp &&
                        outer.proof != WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp &&
                        outer.proof != WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
                        outer.proof != WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint &&
                        outer.proof != WindowsForeignVpnTransportProof::ReconnectingOpenVpn;
                }); })) {
            // The kernel process has WFP's special ALE application identity
            // "System", not the service executable or every SYSTEM user.
            constexpr wchar_t system[] = L"System";
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(system);
            systemApplication.assign(bytes, bytes + sizeof(system));
        }
        for (const auto& vpn : inventory->splitVpns) for (const auto& outer : vpn.outerTransports)
            if (outer.proof == WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp ||
                outer.proof == WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp ||
                outer.proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint ||
                outer.proof == WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint ||
                outer.proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn)
                requiredOpenVpnApplications.push_back(outer);
        bool applicationsPinned = true;
        WindowsManagedAwgDiagnosticDetail pinDetail;
        if (!requiredOpenVpnApplications.empty()) {
            WindowsManagedAwgDiagnosticScope pinScope;
            applicationsPinned = readOpenVpnApplications(requiredOpenVpnApplications, openVpnApplications, pinnedFiles);
            pinDetail = windowsManagedAwgDiagnosticDetail();
        }
        if (!applicationsPinned) {
            coexistenceError = WindowsForeignVpnInventoryError::UntrustedTransport;
            coexistenceDetail = {16U};
            coexistenceDetail.proofStep = static_cast<std::uint32_t>(pinDetail.step);
            coexistenceDetail.proofStatus = pinDetail.status;
            reportCoexistenceError();
            return false;
        }
        if (desired.applicationsMode == SplitTunnelMode::Include &&
            std::ranges::any_of(openVpnApplications, [&](const auto& app) {
                return std::ranges::find(desired.applications, app.applicationId) != desired.applications.end();
            })) {
            coexistenceError = WindowsForeignVpnInventoryError::UnsupportedTransport;
            coexistenceDetail = {20U};
            reportCoexistenceError(); return false;
        }
        const auto permits = makeWindowsWfpForeignSplitPermits(*inventory, systemApplication, openVpnApplications);
        if (!permits) {
            coexistenceError = WindowsForeignVpnInventoryError::UnsupportedTransport;
            coexistenceDetail = {11U};
            reportCoexistenceError();
            return false;
        }
        // No writes for a stable observation. In particular, an OpenVPN file
        // pin read does not justify re-authorizing every live foreign flow.
        const auto reportLanOnly = [&] {
            for (const auto& vpn : inventory->splitVpns) if (vpn.lanOnly)
                diagnostics::record(diagnostics::Event::AgentCommandResult, {
                    {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 19U},
                    {diagnostics::Field::Success, 1U}, {diagnostics::Field::InterfaceLuid, vpn.interfaceLuid},
                    {diagnostics::Field::InterfaceIndex, vpn.interfaceIndex}, {diagnostics::Field::Count, vpn.routes.size()},
                    {diagnostics::Field::Configured, vpn.outerTransports.size()},
                    {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
                    {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
                    {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
                });
            for (const auto& app : openVpnApplications)
                diagnostics::record(diagnostics::Event::AgentCommandResult, {
                    {diagnostics::Field::Operation, 107U},
                    {diagnostics::Field::NativeSubstep,
                        app.imageProof == WindowsOpenVpnImageProof::SignedEndpointPinned ? 22U : 21U},
                    {diagnostics::Field::Success, 1U},
                    {diagnostics::Field::Count, static_cast<std::uint64_t>(std::ranges::count_if(requiredOpenVpnApplications, [&](const auto& outer) {
                        return _wcsicmp(app.executablePath.c_str(), outer.executablePath.c_str()) == 0;
                    }))},
                    {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
                    {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
                    {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
                });
        };
        WindowsManagedAwgDiagnosticScope publicationDiagnosticScope;
        if (*permits == coexistence.filters()) {
            if (!coexistence.observe()) return reportCoexistencePublicationFailure(4U);
            const bool recovered = reportedCoexistenceError != WindowsForeignVpnInventoryError::None;
            reportCoexistenceError();
            if (recovered) reportLanOnly();
            return true;
        }
        if (!permits->empty()) {
            EngineHandle metadata;
            SecurityDescriptor security;
            if (!metadata.open() || !security.create()) return reportCoexistencePublicationFailure(1U);
            Transaction transaction(metadata.get());
            if (!transaction.begin() || !providerIsOwned(metadata.get()) || !subLayerIsOwned(metadata.get()) ||
                !addProviderAndSubLayer(metadata.get(), security.get()) || !transaction.commit())
                return reportCoexistencePublicationFailure(2U);
        }
        struct Publication final : IWindowsWfpCoexistencePublication {
            State& state;
            const std::vector<WindowsWfpGuardFilter>& permits;
            std::vector<std::shared_ptr<void>>& files;
            Publication(State& value, const std::vector<WindowsWfpGuardFilter>& filters,
                std::vector<std::shared_ptr<void>>& held) : state(value), permits(filters), files(held) {}
            bool releaseOwnedBlocks() noexcept override { return state.releaseOwnedBlocksForCoexistence(); }
            bool publishPermits() noexcept override
            {
                return state.coexistence.replace(permits, std::move(files));
            }
        } publication(*this, *permits, pinnedFiles);
        // Publish the completely verified replacement in one BFE transaction.
        // Keeping unchanged BLOCKs avoids an Internet-open interval on every
        // ordinary route notification or temporary proof/read failure.
        const bool applied = publishWindowsWfpCoexistencePermits(publication);
        if (applied) {
            reportCoexistenceError();
            reportLanOnly();
        }
        return applied || reportCoexistencePublicationFailure(3U);
    }

    void releaseBlocksAfterCoexistenceFailure() noexcept
    {
        observationReuse.clear();
        if (coexistenceProjection == CoexistenceProjection::Open) return;
        if (lastDesired && (lastDesired->inverseMode || hasRoutingRules(lastDesired->tunnels))) return;
        // Application selectors have no R2 whole-PC escape. Retain the last
        // exact LAN/socket permits and desired policy while reporting refusal;
        // resetting it would both sever remote LAN access and lose the strict
        // application-only inventory policy on the following notification.
        if (!windowsWfpCoexistenceFailureRequiresOpen(coexistenceError, requestedPersistent,
                lastDesired && lastDesired->applicationsMode != SplitTunnelMode::Off)) return;
        try {
            // Ordinary Normal preserves R2's neighbour escape. Strict and
            // retained reconnects were refused above and keep their block.
            // Close ordinary session/whole-PC block debt only. The collector
            // retains accepted site/application BLOCKs until explicit Off;
            // coexistence failure must not turn their fail-closed policy open.
            if (isolatedCoexistence) {
                if (!isolatedCoexistence->releaseGlobalBlocks()) return;
            } else {
                // Invalidate prior health proof before attempting session
                // rundown, which can succeed independently of the sweep.
                coexistenceProjection = CoexistenceProjection::Opening;
                if (!dynamicEngine.close()) return;
                EngineHandle engine;
                if (!engine.open()) return;
                Transaction transaction(engine.get());
                std::vector<GUID> blocks;
                if (!transaction.begin() || !collectExactlyOwnedBlocks(engine.get(), blocks, false) ||
                    !deleteFilters(engine.get(), blocks) || !transaction.commit()) return;
                (void)closeCoexistence();
            }
            // Only the installed projection is suspended. The last accepted
            // owner policy remains the authority for recovery on a clear route.
            coexistenceProjection = CoexistenceProjection::Open;
        } catch (...) {}
    }

    void forgetSuspendedCoexistencePolicy() noexcept
    {
        if (coexistenceProjection == CoexistenceProjection::Published) return;
        forgetProjection();
        protectionRequested = false;
    }

    void onNetworkChange() noexcept
    {
        try {
            // Stop owns its independent sweep and serialized retirement. A
            // route/address callback has no additional teardown authority:
            // opening another BFE writer here used to keep the State lease
            // busy for every queued notification during adapter removal.
            if (authorityReconciliationDeferred.load(std::memory_order_acquire) ||
                blockingInterrupted.load(std::memory_order_acquire)) return;
            detail::runWindowsWfpNetworkNotification(mutex, blockingInterrupted,
                [this] {
            const LeaseOwner owner(*this, 1U);
            struct StageReset {
                std::atomic<unsigned>& stage;
                ~StageReset() { stage.store(0U, std::memory_order_release); }
            } stageReset{notificationStage};
            if (authorityReconciliationDeferred.load(std::memory_order_acquire)) return;
            // Withdraw stale local subnets independently of foreign-VPN proof.
            notificationStage.store(1U, std::memory_order_release);
            if (!isolatedCoexistence) (void)refreshDirectLan();
            // Route/address reads and endpoint/application proofs precede any
            // change to our BLOCKs. Only a confirmed unsafe foreign neighbour
            // grants the explicit R2 escape, surfaced as a typed conflict.
            notificationStage.store(2U, std::memory_order_release);
            if (!refreshAndProjectCoexistence() &&
                windowsWfpCoexistenceFailureRequiresOpen(coexistenceError)) {
                notificationStage.store(3U, std::memory_order_release);
                releaseBlocksAfterCoexistenceFailure();
            }
            });
        } catch (...) { /* The next health read retries native observation. */ }
    }

    void subscribe() noexcept
    {
        (void)NotifyRouteChange2(AF_UNSPEC, &State::routeChanged, this, FALSE, &routeNotification);
        (void)NotifyIpInterfaceChange(AF_UNSPEC, &State::interfaceChanged, this, FALSE, &interfaceNotification);
        (void)NotifyUnicastIpAddressChange(AF_UNSPEC, &State::addressChanged, this, FALSE, &addressNotification);
    }

    static void CALLBACK routeChanged(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE)
    { static_cast<State*>(context)->onNetworkChange(); }
    static void CALLBACK interfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE)
    { static_cast<State*>(context)->onNetworkChange(); }
    static void CALLBACK addressChanged(PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE)
    { static_cast<State*>(context)->onNetworkChange(); }

    void reportMissingCanonicalPolicy(const std::uint32_t producer) noexcept
    {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 24U},
            {diagnostics::Field::ApiError, producer}, {diagnostics::Field::Success, 0U},
            {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
        if (isolatedCoexistence) {
            coexistenceError = isolatedCoexistence->refreshCoexistence({});
            return;
        }
        const auto routes = readWindowsForeignVpnRouteAssessment(excludedAdapterGuids, {});
        if (routes.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel) {
            coexistenceError = WindowsForeignVpnInventoryError::ForeignFullTunnel;
            coexistenceDetail = {3U, routes.interfaceLuid};
            reportCoexistenceError();
            releaseBlocksAfterCoexistenceFailure();
        }
    }

    // origin: 1 authorized selector publication, 2 ordinary reconcile.
    // count = refusal reason (see reconcile), api/system = first native step.
    void reportReconcileRefusal(const std::uint32_t origin,
        const WindowsManagedAwgDiagnosticDetail& native) noexcept
    {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 107U}, {diagnostics::Field::NativeSubstep, 28U},
            {diagnostics::Field::Configured, origin}, {diagnostics::Field::Count, reconcileRefusal},
            {diagnostics::Field::ApiError, static_cast<std::uint64_t>(native.step)},
            {diagnostics::Field::SystemError, native.status},
            {diagnostics::Field::Ready, (persistent ? 1U : 0U) | (requestedPersistent ? 2U : 0U) |
                (protectionRequested ? 4U : 0U) | (lastDesired ? 8U : 0U) |
                (dynamicEngine.get() != nullptr ? 16U : 0U) | (retainedLifetimeTransition ? 32U : 0U)},
            {diagnostics::Field::Busy, static_cast<std::uint64_t>(coexistenceError)},
            {diagnostics::Field::Success, 0U},
            {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
    }

    [[nodiscard]] bool refreshAndProjectCoexistence()
    {
        if (blockingInterrupted.load(std::memory_order_acquire))
            return isolatedCoexistence || removeInterruptedOwnedBlocks();
        if (!lastDesired) {
            if (!protectionRequested) return true;
            // A failed policy publication is not authority for a new default
            // ProtectedTunnel transport evaluation. It used to overwrite the
            // admitted Apps proof with 6335, hiding the original BFE failure.
            // Keep canonical-image absence unavailable and only check routes
            // for the independent ordinary-Normal full-tunnel escape.
            reportMissingCanonicalPolicy(6380U);
            return false;
        }
        if (!refreshCoexistence(*lastDesired)) return false;
        // A new foreign split VPN must not rely on a dynamic exception above
        // a surviving Strict block. Reproject before returning protection.
        if (coexistenceProjection == CoexistenceProjection::Published &&
            persistent == windowsWfpGuardPersistentLifetime(requestedPersistent, coexistence.filters(),
                sessionOnlyPolicyLifetime, lastDesired->inverseMode)) return true;
        const auto desired = canonicalLastDesired();
        return desired && reconcile(*desired, true, requestedPersistent);
    }

    [[nodiscard]] bool reconcile(const WindowsWfpGuardDesiredState& requested,
        const bool createIfAbsent, const bool requestedPersistentMode,
        const bool authorizedSelectorReplacement = false)
    {
        // Every refusal below is otherwise silent; the caller reports this
        // numeric reason together with the first failing native step.
        reconcileRefusal = 0U;
        observationReuse.clear();
        const auto refuse = [this](const std::uint32_t reason) noexcept {
            reconcileRefusal = reason;
            return false;
        };
        if (blockingInterrupted.load(std::memory_order_acquire)) {
            if (!isolatedCoexistence) (void)removeInterruptedOwnedBlocks();
            return refuse(1U);
        }
        if (!isCanonicalDesiredState(requested)) return refuse(2U);
        protectionRequested = protectionRequested || windowsWfpGuardNeedsLifetimeBarrier(requested);
        if (isolatedCoexistence) {
            if (!refreshCoexistence(requested)) {
                releaseBlocksAfterCoexistenceFailure();
                return refuse(12U);
            }
            if (!isolatedCoexistence->applyProjection(requested)) return refuse(19U);
            const auto targetPersistent = windowsWfpGuardPersistentLifetime(requestedPersistentMode,
                {}, sessionOnlyPolicyLifetime, requested.inverseMode);
            acceptProjection(requested, targetPersistent, requestedPersistentMode);
            return true;
        }
        EngineHandle ordinary;
        if (!ordinary.open()) return refuse(3U);
        bool replacingRetainedSelectors = false;
        if (!requested.inverseMode) {
            // A missing/corrupt accepted-policy file grants no authority to
            // forget persistent selected-address protection during recovery.
            // Only the per-call authenticated selector-publication seam may
            // replace Q atomically with the new global/open projection.
            const auto inversePresent = readInversePolicyPresent(ordinary.get());
            if (!inversePresent) return refuse(4U);
            if (*inversePresent && !authorizedSelectorReplacement) return refuse(5U);
            replacingRetainedSelectors = *inversePresent;
        }
        {
            // R5: an obsolete direct action in our exact namespace is cleanup
            // debt, not foreign authority. Remove only unrecognised actions
            // before interpreting retained intent; never infer old scope from
            // an unknown tag and never delete another provider's filters.
            Transaction recovery(ordinary.get());
            std::vector<GUID> obsolete;
            if (!recovery.begin()) return refuse(6U);
            if (!collectExactlyOwnedBlocks(ordinary.get(), obsolete, true, true, {}, true)) return refuse(7U);
            if (!deleteFilters(ordinary.get(), obsolete)) return refuse(8U);
            if (!recovery.commit()) return refuse(9U);
        }
        const auto desired = readMergedDesired(ordinary.get(), requested);
        if (!desired) {
            if (protectionRequested) reportMissingCanonicalPolicy(6381U);
            return refuse(10U);
        }
        if (providerStatus(ordinary.get()) == WindowsWfpGuardProviderStatus::DisabledOwned) {
            // A disabled old provider must be recreated before supplemental
            // filters can reference its sublayer; otherwise those live dynamic
            // references would make the old container impossible to remove.
            SecurityDescriptor security;
            if (!closeCoexistence() || !security.create() ||
                !eraseFiltersAndPrepareMetadata(ordinary.get(), true, security.get())) return refuse(11U);
        }
        if (!refreshCoexistence(*desired)) {
            if (windowsWfpCoexistenceFailureRequiresOpen(coexistenceError)) releaseBlocksAfterCoexistenceFailure();
            return refuse(12U);
        }
        const bool targetPersistent = windowsWfpGuardPersistentLifetime(requestedPersistentMode,
            coexistence.filters(), sessionOnlyPolicyLifetime, desired->inverseMode);
        if (!createIfAbsent && providerStatus(ordinary.get()) == WindowsWfpGuardProviderStatus::Absent) {
            return (desired->filters.empty() && desired->tunnels.empty()) || refuse(13U);
        }

        const bool switchingToDynamic = !targetPersistent && dynamicEngine.get() == nullptr;
        const bool switchingToPersistent = targetPersistent && dynamicEngine.get() != nullptr;
        auto transition = std::make_unique<LifetimeTransitionGuard>();
        WindowsOwnedPolicyRollbackImage rollback;
        const auto restorePrevious = [this, &rollback, &ordinary]() noexcept {
            if (blockingInterrupted.load(std::memory_order_acquire)) {
                (void)removeInterruptedOwnedBlocks();
                return true;
            }
            if (rollback.captured)
                return restoreWindowsOwnedPolicyRollbackImage(ordinary.get(), rollback, blockingInterrupted);
            if (!lastDesired || coexistenceProjection != CoexistenceProjection::Published) return true;
            // Restore the previous blocking lifetime after a failed handoff;
            // dynamic foreign permits do not revoke an owner's Strict block.
            const bool restorePersistent = persistent;
            if (!restorePersistent && !dynamicEngine.open(true)) return false;
            WindowsWfpReconciliationTransaction previous(
                restorePersistent ? nullptr : dynamicEngine.get(), !restorePersistent,
                false, &blockingInterrupted);
            try {
                const auto previousDesired = canonicalLastDesired();
                if (previousDesired && previous.open() &&
                    reconcileWindowsWfpGuardPolicyTransaction(previous, *previousDesired)) {
                    persistent = restorePersistent;
                    return true;
                }
            } catch (...) {}
            return false;
        };
        const auto retainFailedHandoff = [&]() noexcept {
            if (!restorePrevious() && !blockingInterrupted.load(std::memory_order_acquire) &&
                windowsWfpGuardNeedsLifetimeBarrier(*desired))
                retainedLifetimeTransition = std::move(transition);
        };
        if (switchingToDynamic || switchingToPersistent) {
            // This barrier is itself process-owned; any failed Normal handoff
            // therefore opens on a hard crash instead of stranding a block.
            // Publishing empty open metadata is also used by NoBlocking. It
            // must never briefly arm the handoff barrier itself.
            if (windowsWfpGuardNeedsLifetimeBarrier(*desired) &&
                !transition->arm(*desired, coexistence.filters(), &blockingInterrupted)) return refuse(14U);
            SecurityDescriptor security;
            if (!security.create()) return refuse(15U);
            const HANDLE oldEngine = switchingToPersistent
                ? dynamicEngine.get() : ordinary.get();
            if (!eraseFiltersAndPrepareMetadata(oldEngine, switchingToDynamic, security.get(),
                    replacingRetainedSelectors && switchingToDynamic ? &rollback : nullptr))
                return refuse(16U);
            if (switchingToDynamic && !dynamicEngine.open(true)) {
                retainFailedHandoff();
                return refuse(17U);
            }
        }

        bool ok = false;
        bool transactionOpened = false;
        {
            WindowsWfpReconciliationTransaction transaction(
                targetPersistent ? nullptr : dynamicEngine.get(), !targetPersistent,
                false, &blockingInterrupted);
            transactionOpened = transaction.open();
            ok = transactionOpened &&
                reconcileWindowsWfpGuardPolicyTransaction(transaction, *desired, createIfAbsent);
        }
        if (!ok) {
            // An ordinary failed diff aborts atomically and must retain the
            // active tunnel's existing guard. On a lifetime handoff restore
            // the previous policy before removing the temporary deny barrier.
            if (switchingToDynamic) (void)dynamicEngine.close();
            if (switchingToDynamic || switchingToPersistent) retainFailedHandoff();
            // 18/19 dynamic or persistent target: 18 open, 19 diff/commit.
            return refuse((transactionOpened ? 19U : 18U) + (targetPersistent ? 100U : 0U));
        }
        if (switchingToPersistent && !dynamicEngine.close()) return refuse(20U);
        if (blockingInterrupted.load(std::memory_order_acquire)) {
            (void)removeInterruptedOwnedBlocks();
            return refuse(21U);
        }
        acceptProjection(*desired, targetPersistent, requestedPersistentMode);
        retainedLifetimeTransition.reset();
        return true;
    }

    void acceptProjection(const WindowsWfpGuardDesiredState& desired, const bool targetPersistent,
        const bool requestedPersistentMode)
    {
        persistent = targetPersistent;
        requestedPersistent = requestedPersistentMode;
        lastDesired = desired;
        routingFiltersDirty = false;
        coexistenceProjection = CoexistenceProjection::Published;
    }
};

namespace {

// Runs one reconcile with native failure capture and reports a refusal. The
// first failing native step is propagated to an enclosing diagnostic scope,
// exactly as it was recorded before this scope existed.
template <class NativeState, class Reconcile>
[[nodiscard]] bool reconcileReported(NativeState& state, const std::uint32_t origin, Reconcile&& reconcile)
{
    WindowsManagedAwgDiagnosticDetail native;
    bool ok = false;
    {
        WindowsManagedAwgDiagnosticScope scope;
        ok = reconcile();
        if (!ok) native = windowsManagedAwgDiagnosticDetail();
    }
    if (ok) return true;
    if (native.step != WindowsManagedAwgDiagnosticStep::None)
        (void)windowsManagedAwgDiagnosticFailure(native.step, native.status);
    state.reportReconcileRefusal(origin, native);
    return false;
}

} // namespace

std::optional<std::vector<std::uint8_t>> WindowsSystemWfpNativeApi::applicationIdForExecutable(
    const std::string_view executable) noexcept
{
    return windowsSplitApplicationId(executable);
}

std::optional<std::vector<std::uint8_t>> WindowsSystemWfpNativeApi::applicationIdForLiveExecutable(
    const std::string_view executable) noexcept
{
    return windowsSplitApplicationId(executable, true);
}

std::optional<std::vector<std::uint8_t>> WindowsSystemWfpNativeApi::currentApplicationId() noexcept
{
    try {
        std::wstring image(32768U, L'\0');
        const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
        if (length == 0U || length >= image.size()) return std::nullopt;
        image.resize(length);
        FwpmOwnedMemory<FWP_BYTE_BLOB> app;
        if (FwpmGetAppIdFromFileName0(image.c_str(), app.output()) != ERROR_SUCCESS ||
            !app.get() || !app.get()->data || app.get()->size == 0U || app.get()->size > 8192U) return std::nullopt;
        return std::vector<std::uint8_t>(app.get()->data, app.get()->data + app.get()->size);
    } catch (...) { return std::nullopt; }
}

WindowsSystemWfpNativeApi::WindowsSystemWfpNativeApi(
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids, const bool persistentProtectionRequested)
    : state_(std::make_unique<State>())
{
    state_->excludedAdapterGuids = std::move(excludedAdapterGuids);
    // Set before notification registration: the first route callback may run
    // before the service has constructed its guard/runtime coordinator.
    state_->requestedPersistent = state_->persistent = persistentProtectionRequested;
    state_->subscribe();
}
WindowsSystemWfpNativeApi::~WindowsSystemWfpNativeApi() = default;

WindowsSystemWfpNativeApi::WindowsSystemWfpNativeApi(std::shared_ptr<IWindowsWfpOwnedBlockProof> isolatedProof)
    : state_(std::make_unique<State>())
{
    if (!isolatedProof) throw std::invalid_argument("isolated WFP BLOCK proof is required");
    state_->isolatedCoexistence = std::dynamic_pointer_cast<IWindowsWfpCoexistenceTestApi>(isolatedProof);
    state_->isolatedProof = std::move(isolatedProof);
}

void WindowsSystemWfpNativeApi::refreshIsolatedCoexistence() noexcept
{
    if (state_->isolatedCoexistence) state_->onNetworkChange();
}

bool WindowsSystemWfpNativeApi::setDirectLanChoice(
    const std::optional<WireGuardEndpoint>& endpoint, const bool choiceUnavailable) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        state_->directLanEndpoint = endpoint;
        state_->directLanChoiceUnavailable = choiceUnavailable;
        return state_->refreshDirectLan();
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::removeOwnedBlocksForOwnerRelease() noexcept
{
    return removeInterruptedOwnedBlocks();
}

bool WindowsSystemWfpNativeApi::removeOwnedBlocksForIndependentOwnerRelease() noexcept
{
    // A zero FWPM_SESSION0 timeout selects the BFE default. That wait can
    // outlive the independent client's entire Stop budget while a canceled
    // session/notification owns the transaction writer. Never claim Open on
    // timeout: return refusal and retain Stop interruption for a later proof.
    return removeInterruptedOwnedBlocks(500U);
}

void WindowsSystemWfpNativeApi::deferBootstrapAuthorityReconciliation(const bool blocked) noexcept
{
    state_->authorityReconciliationDeferred.store(blocked, std::memory_order_release);
}

void WindowsSystemWfpNativeApi::interruptBlockingOpenOnly() noexcept
{
    state_->blockingInterruptionsInFlight.fetch_add(1U, std::memory_order_acq_rel);
    state_->blockingInterruptionEpoch.fetch_add(1U, std::memory_order_acq_rel);
    state_->blockingInterrupted.store(true, std::memory_order_release);
    state_->blockingInterruptionsInFlight.fetch_sub(1U, std::memory_order_release);
}

bool WindowsSystemWfpNativeApi::retireStoppedOwnerReleaseAfterCleanup() noexcept
{
    return completeStoppedOwnerReleaseAfterCleanup(false);
}

bool WindowsSystemWfpNativeApi::retireAndResetStoppedOwnerReleaseAfterCleanup() noexcept
{
    return completeStoppedOwnerReleaseAfterCleanup(true);
}

bool WindowsSystemWfpNativeApi::completeStoppedOwnerReleaseAfterCleanup(const bool resetInterruption) noexcept
{
    using Clock = std::chrono::steady_clock;
    // A real in-flight native operation still has to drain before reset. Do
    // not spend a whole connection budget waiting on it under the coordinator
    // lease: leave the Stop fence/debt intact and retry on the cleanup lane.
    constexpr auto leaseBudget = std::chrono::milliseconds(75);
    const auto started = Clock::now();
    const auto deadline = started + leaseBudget;
    const auto stopEpoch = state_->blockingInterruptionEpoch.load(std::memory_order_acquire);
    unsigned misses = 0U, firstOwner = 0U, firstNotificationStage = 0U;
    const auto complete = [&](const unsigned reason) {
        diagnostics::record(diagnostics::Event::ConnectPhase, {
            {diagnostics::Field::Operation, 777U}, {diagnostics::Field::NativeSubstep, reason},
            {diagnostics::Field::Success, reason == 0U},
            {diagnostics::Field::Count, firstOwner}, {diagnostics::Field::RetryAttempt, misses},
            {diagnostics::Field::ProbeStage, firstNotificationStage},
            {diagnostics::Field::DelayMilliseconds, static_cast<std::uint64_t>(leaseBudget.count())},
            {diagnostics::Field::DurationMilliseconds, static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count())},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
        return reason == 0U;
    };
    try {
        // The independent sweep cannot wait for this object's native lease.
        // Its exact-owned opening is not retirement of lastDesired. Complete
        // that obligation only after the runtime's strict engine/journal proof
        // and the wrapper's empty-tunnel checks, while interruption still bars
        // every old notification/reconcile transaction from publishing again.
        // Keep try-lock acquisition: an unbounded lock here could deadlock
        // serialized coordinator/wrapper cleanup behind a suspended native
        // notification/BFE call. The independent Stop never enters this lane.
        // Notifications own only State's lease and BFE resources, never the
        // wrapper/coordinator locks held by this caller, so they can drain.
        // One exact deadline bounds lease acquisition. Keep that lease through
        // both native proofs, whose existing BFE calls are not timed out here,
        // without a notification racing retirement and interruption reset.
        std::unique_lock lock(state_->mutex, std::defer_lock);
        for (;;) {
            if (state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U ||
                state_->blockingInterruptionEpoch.load(std::memory_order_acquire) != stopEpoch)
                return complete(8U);
            if (state_->authorityReconciliationDeferred.load(std::memory_order_acquire)) return complete(3U);
            if (Clock::now() >= deadline) return complete(1U);
            if (lock.try_lock()) {
                // A descheduled caller can resume between the precheck and
                // try_lock. A late acquisition must retain cleanup debt too.
                if (Clock::now() >= deadline) return complete(1U);
                break;
            }
            if (misses++ == 0U) {
                firstOwner = state_->leaseOwner.load(std::memory_order_acquire);
                if (firstOwner == 1U)
                    firstNotificationStage = state_->notificationStage.load(std::memory_order_acquire);
                if (state_->isolatedProof) state_->isolatedProof->cleanupLeaseContended();
            }
            const auto now = Clock::now();
            if (now >= deadline) return complete(1U);
            std::this_thread::sleep_until(std::min(deadline, now + std::chrono::milliseconds(1)));
        }
        const State::LeaseOwner owner(*state_, 6U);
        if (!state_->blockingInterrupted.load(std::memory_order_acquire)) return complete(2U);
        if (state_->authorityReconciliationDeferred.load(std::memory_order_acquire)) return complete(3U);
        {
            diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpTransactionReadback);
            const auto debt = state_->observeOwnedBlockDebtLocked();
            if (debt == WindowsWfpOwnedBlockObservation::Unknown) return complete(5U);
            if (debt != WindowsWfpOwnedBlockObservation::Absent) return complete(6U);
        }
        if (state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U ||
            state_->blockingInterruptionEpoch.load(std::memory_order_acquire) != stopEpoch ||
            state_->authorityReconciliationDeferred.load(std::memory_order_acquire)) return complete(8U);
        // End the readback transaction before a retained dynamic transition's
        // engine is closed. State's lease and interruption remain held here.
        state_->forgetProjection();
        state_->protectionRequested = false;
        state_->requestedPersistent = false;
        state_->retainedLifetimeTransition.reset();
        if (resetInterruption) {
            // Keep the independent reset proof; the first readback authorizes
            // metadata retirement only, and is not reused as reset authority.
            if (state_->observeOwnedBlockDebtLocked() != WindowsWfpOwnedBlockObservation::Absent)
                return complete(9U);
            if (state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U ||
                state_->blockingInterruptionEpoch.load(std::memory_order_acquire) != stopEpoch ||
                state_->authorityReconciliationDeferred.load(std::memory_order_acquire)) return complete(8U);
            state_->blockingInterrupted.store(false, std::memory_order_release);
            if (state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U ||
                state_->blockingInterruptionEpoch.load(std::memory_order_acquire) != stopEpoch) {
                state_->blockingInterrupted.store(true, std::memory_order_release);
                return complete(8U);
            }
        }
        // Retirement alone keeps interruption latched; combined completion
        // clears it only after its separate reset proof and Stop-epoch checks.
        return complete(0U);
    } catch (...) { return complete(7U); }
}

bool WindowsSystemWfpNativeApi::resetBlockingInterruptionAfterCleanup() noexcept
{
    try {
        // Every old reconcile/notification transaction owns this same lease.
        // No blocked native call can commit after the interruption is reset.
        // A paused notification cleanup keeps its old release authority under
        // this lease. Refuse immediately instead of waiting in user Stop;
        // background cleanup can retry after that notification drains.
        const std::unique_lock lock(state_->mutex, std::try_to_lock);
        if (!lock.owns_lock()) return false;
        const State::LeaseOwner owner(*state_, 6U);
        const auto stopEpoch = state_->blockingInterruptionEpoch.load(std::memory_order_acquire);
        if (state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U) return false;
        if (state_->protectionRequested || (state_->lastDesired &&
                (!state_->lastDesired->tunnels.empty() || !state_->lastDesired->filters.empty()))) return false;
        if (state_->observeOwnedBlockDebtLocked() != WindowsWfpOwnedBlockObservation::Absent ||
            state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U ||
            state_->blockingInterruptionEpoch.load(std::memory_order_acquire) != stopEpoch ||
            state_->authorityReconciliationDeferred.load(std::memory_order_acquire)) return false;
        state_->blockingInterrupted.store(false, std::memory_order_release);
        if (state_->blockingInterruptionsInFlight.load(std::memory_order_acquire) != 0U ||
            state_->blockingInterruptionEpoch.load(std::memory_order_acquire) != stopEpoch) {
            state_->blockingInterrupted.store(true, std::memory_order_release); return false;
        }
        return true;
    } catch (...) { return false; }
}

WindowsWfpGuardFilter windowsWfpGuardFilterForLifetime(
    const WindowsWfpGuardFilter& filter, const bool persistent)
{
    auto projected = filter;
    projected.persistent = persistent && filter.persistent;
    return projected;
}

bool windowsWfpGuardPersistentLifetime(const bool strictRequested,
    const std::span<const WindowsWfpGuardFilter> coexistence,
    const bool sessionOnly, const bool inverseMode) noexcept
{
    (void)coexistence;
    return !sessionOnly && (strictRequested || inverseMode);
}

bool publishWindowsWfpCoexistencePermits(
    IWindowsWfpCoexistencePublication& publication) noexcept
{
    return publication.publishPermits();
}

bool addWindowsWfpCoexistenceFilter(IWindowsWfpCoexistenceFilterApi& api,
    const HANDLE engine, PSECURITY_DESCRIPTOR security, const WindowsWfpGuardFilter& filter,
    const GUID& provider, const GUID& subLayer, const GUID& key, const std::uint32_t ordinal,
    WindowsWfpCoexistencePublicationDetail& detail, const bool xrayEndpoint, const bool dnsGuard) noexcept
{
    detail = coexistenceFilterDetail(filter, ordinal);
    try {
        CoexistenceRegistration registration;
        registration.provider = provider;
        registration.subLayer = subLayer;
        registration.key = key;
        registration.xrayEndpoint = xrayEndpoint;
        registration.dnsGuard = dnsGuard;
        OwnedFwpmFilter native(filter, {});
        configureCoexistenceFilter(native, registration);
        const DWORD result = api.addFilter(engine, native.get(), security);
        if (result != ERROR_SUCCESS) return recordCoexistencePublicationFailure(detail, 2102U, result);
        detail.operation = 2102U;
        return true;
    } catch (const std::bad_alloc&) {
        return recordCoexistencePublicationFailure(detail, 2098U, ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        return recordCoexistencePublicationFailure(detail, 2099U, ERROR_UNHANDLED_EXCEPTION);
    }
}

bool dryRunWindowsWfpCoexistencePermits(const std::span<const WindowsWfpGuardFilter> filters,
    const WindowsWfpCoexistencePublicationObserver& observer) noexcept
{
    WindowsManagedAwgDiagnosticScope scope;
    EngineHandle engine;
    SecurityDescriptor security;
    std::unique_ptr<Transaction> transaction;
    WindowsWfpCoexistencePublicationDetail detail;
    bool allSucceeded = true;
    const auto emit = [&](const std::uint32_t operation, const DWORD status) noexcept {
        detail.operation = operation;
        detail.status = status;
        if (status != ERROR_SUCCESS) allSucceeded = false;
        try { if (observer) observer(detail); }
        catch (...) { allSucceeded = false; }
    };
    const auto nativeResult = [&](const std::uint32_t operation, const bool success) noexcept {
        const auto failure = windowsManagedAwgDiagnosticDetail();
        emit(operation, success ? ERROR_SUCCESS : (failure.status ? failure.status : ERROR_GEN_FAILURE));
        return success;
    };
    try {
        // All keys are isolated. Reusing installed GuardSubLayerKey would
        // either collide or make this diagnostic depend on installed policy.
        // Its clone has the same weight/marker/ACL, with dynamic lifetime and
        // a same-session provider. No persistent-object flag is admitted here.
        if (nativeResult(2000U, engine.open(true)) && nativeResult(2002U, security.create())) {
            transaction = std::make_unique<Transaction>(engine.get());
            if (nativeResult(2003U, transaction->begin())) {
                GUID providerKey{}, subLayerKey{};
                const HRESULT providerGuid = CoCreateGuid(&providerKey);
                const HRESULT subLayerGuid = CoCreateGuid(&subLayerKey);
                emit(2024U, FAILED(providerGuid) ? static_cast<DWORD>(providerGuid) : static_cast<DWORD>(subLayerGuid));
                if (SUCCEEDED(providerGuid) && SUCCEEDED(subLayerGuid)) {
                    FWPM_PROVIDER0 provider{};
                    provider.providerKey = providerKey;
                    provider.displayData.name = const_cast<wchar_t*>(L"Devour dynamic VPN coexistence");
                    provider.providerData = {static_cast<UINT32>(CoexistenceMarker.size()),
                        const_cast<UINT8*>(CoexistenceMarker.data())};
                    const DWORD providerStatus = FwpmProviderAdd0(engine.get(), &provider, security.get());
                    emit(2103U, providerStatus);
                    auto subLayer = makeGuardSubLayer();
                    subLayer.subLayerKey = subLayerKey;
                    subLayer.providerKey = &providerKey;
                    subLayer.flags = 0U;
                    const DWORD subLayerStatus = FwpmSubLayerAdd0(engine.get(), &subLayer, security.get());
                    emit(2104U, subLayerStatus);
                    if (providerStatus == ERROR_SUCCESS && subLayerStatus == ERROR_SUCCESS) {
                        SystemCoexistenceFilterApi api;
                        for (std::size_t ordinal = 0U; ordinal < filters.size(); ++ordinal) {
                            detail = coexistenceFilterDetail(filters[ordinal], static_cast<std::uint32_t>(ordinal));
                            GUID key{};
                            const HRESULT guid = CoCreateGuid(&key);
                            if (FAILED(guid)) { emit(2024U, static_cast<DWORD>(guid)); continue; }
                            (void)addWindowsWfpCoexistenceFilter(api, engine.get(), security.get(), filters[ordinal],
                                providerKey, subLayerKey, key, static_cast<std::uint32_t>(ordinal), detail);
                            emit(detail.operation, detail.status);
                        }
                    }
                }
            }
        }
    } catch (const std::bad_alloc&) {
        emit(2098U, ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        emit(2099U, ERROR_UNHANDLED_EXCEPTION);
    }
    // There is deliberately no commit path, including after individual
    // filter failures. Abort first; session close is the second rundown fence.
    detail = {};
    if (transaction) emit(2005U, transaction->abort());
    transaction.reset();
    const bool closed = engine.close();
    emit(2001U, closed ? ERROR_SUCCESS : engine.status());
    return allSucceeded;
}

bool windowsWfpCoexistenceFailureRequiresOpen(const WindowsForeignVpnInventoryError error,
    const bool persistentProtectionRequested, const bool applicationPolicyActive) noexcept
{
    return !applicationPolicyActive && !persistentProtectionRequested && (error == WindowsForeignVpnInventoryError::ForeignFullTunnel ||
        error == WindowsForeignVpnInventoryError::UnsupportedTransport ||
        error == WindowsForeignVpnInventoryError::UntrustedTransport);
}

bool WindowsSystemWfpNativeApi::setProtectionPersistence(const bool persistent) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        const bool targetPersistent = windowsWfpGuardPersistentLifetime(persistent, state_->coexistence.filters(),
            state_->sessionOnlyPolicyLifetime, state_->lastDesired && state_->lastDesired->inverseMode);
        if (!state_->retainedLifetimeTransition && state_->requestedPersistent == persistent &&
            state_->persistent == targetPersistent) return true;
        // Latch the owner's requested lifetime before reconciliation, including
        // its failure branches. Failed promotion must not authorize an open.
        state_->requestedPersistent = persistent;
        if (!state_->lastDesired) {
            state_->persistent = targetPersistent;
            return true;
        }
        const auto desired = state_->canonicalLastDesired();
        return desired && state_->reconcile(*desired, true, persistent);
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::setSessionOnlyPolicyLifetime(const bool sessionOnly) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        if (sessionOnly) state_->forgetSuspendedCoexistencePolicy();
        if (state_->sessionOnlyPolicyLifetime == sessionOnly) return true;
        if (sessionOnly && !state_->lastDesired && !state_->isolatedProof) {
            // A previous release could persist NoBlocking selectors. Fresh
            // NoBlocking authority must open that image before accepting a
            // new session. Live changes use reconcile's protected handoff.
            if (!removeInterruptedOwnedBlocks()) return false;
            state_->persistent = false;
            state_->requestedPersistent = false;
        }
        state_->sessionOnlyPolicyLifetime = sessionOnly;
        return true;
    } catch (...) { return false; }
}

struct WindowsManagedAwgEndpointPermit::State {
    std::mutex mutex;
    HANDLE engine{nullptr};
    HANDLE helperFile{INVALID_HANDLE_VALUE};
    std::shared_ptr<ManagedAwgEndpointRegistration> registration;
    std::shared_ptr<IWindowsManagedAwgEndpointNativeApi> native;
};
namespace {
struct CloseAwgFile { void operator()(void* handle) const noexcept { if (handle) CloseHandle(handle); } };
struct CloseAwgEngine {
    IWindowsManagedAwgEndpointNativeApi* native;
    void operator()(void* handle) const noexcept { if (handle) (void)native->closeEngine(handle); }
};

class SystemManagedAwgEndpointNativeApi final : public IWindowsManagedAwgEndpointNativeApi {
public:
    DWORD applicationId(const std::filesystem::path& path, std::vector<std::uint8_t>& bytes) noexcept override
    {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpReconcile);
        FwpmOwnedMemory<FWP_BYTE_BLOB> value;
        const DWORD result = FwpmGetAppIdFromFileName0(path.c_str(), value.output());
        if (result != ERROR_SUCCESS) return result;
        // Invalid successful output is diagnosed by the caller as a proof error.
        if (!value.get() || !value.get()->data || value.get()->size > 4096U) return ERROR_SUCCESS;
        try { bytes.assign(value.get()->data, value.get()->data + value.get()->size); }
        catch (...) { (void)awgNativeFailure(1010U); }
        return ERROR_SUCCESS;
    }
    DWORD createGuid(GUID& key) noexcept override { return static_cast<DWORD>(CoCreateGuid(&key)); }
    DWORD openMetadataEngine(HANDLE& engine) noexcept override
    { return FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, nullptr, &engine); }
    DWORD openDynamicEngine(HANDLE& engine) noexcept override
    {
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        return FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &engine);
    }
    DWORD closeEngine(const HANDLE engine) noexcept override { return FwpmEngineClose0(engine); }
    DWORD begin(const HANDLE engine) noexcept override { return FwpmTransactionBegin0(engine, 0U); }
    DWORD addProvider(const HANDLE engine, const FWPM_PROVIDER0& provider, PSECURITY_DESCRIPTOR sd) noexcept override
    { return FwpmProviderAdd0(engine, &provider, sd); }
    DWORD addSubLayer(const HANDLE engine, const FWPM_SUBLAYER0& subLayer, PSECURITY_DESCRIPTOR sd) noexcept override
    { return FwpmSubLayerAdd0(engine, &subLayer, sd); }
    DWORD addFilter(const HANDLE engine, const FWPM_FILTER0& filter, PSECURITY_DESCRIPTOR sd) noexcept override
    { return FwpmFilterAdd0(engine, &filter, sd, nullptr); }
    DWORD commit(const HANDLE engine) noexcept override { return FwpmTransactionCommit0(engine); }
    void abort(const HANDLE engine) noexcept override { (void)FwpmTransactionAbort0(engine); }
    DWORD readFilter(const HANDLE engine, const GUID& key,
        const std::function<void(const FWPM_FILTER0*)>& visitor) noexcept override
    {
        FwpmOwnedMemory<FWPM_FILTER0> actual;
        const DWORD result = FwpmFilterGetByKey0(engine, &key, actual.output());
        if (result == ERROR_SUCCESS) {
            try { visitor(actual.get()); } catch (...) { (void)awgNativeFailure(1021U); }
        }
        return result;
    }
    DWORD readProvider(const HANDLE engine, const GUID& key,
        const std::function<void(const FWPM_PROVIDER0*)>& visitor) noexcept override
    {
        FwpmOwnedMemory<FWPM_PROVIDER0> actual;
        const DWORD result = FwpmProviderGetByKey0(engine, &key, actual.output());
        if (result == ERROR_SUCCESS) {
            try { visitor(actual.get()); } catch (...) { (void)awgNativeFailure(1021U); }
        }
        return result;
    }
    DWORD readSubLayer(const HANDLE engine, const GUID& key,
        const std::function<void(const FWPM_SUBLAYER0*)>& visitor) noexcept override
    {
        FwpmOwnedMemory<FWPM_SUBLAYER0> actual;
        const DWORD result = FwpmSubLayerGetByKey0(engine, &key, actual.output());
        if (result == ERROR_SUCCESS) {
            try { visitor(actual.get()); } catch (...) { (void)awgNativeFailure(1021U); }
        }
        return result;
    }
};

// All protection modes share these persistent containers, but their existence
// does not install policy. Dynamic endpoint references must never depend on a
// different dynamic session, nor turn a soft endpoint permit into a hard one.
[[nodiscard]] bool managedAwgGuardMetadata(
    IWindowsManagedAwgEndpointNativeApi& native, const HANDLE engine,
    PSECURITY_DESCRIPTOR createIfAbsent = nullptr) noexcept
{
    bool matches = false;
    DWORD result = native.readProvider(engine, GuardProviderKey, [&](const FWPM_PROVIDER0* actual) {
        matches = actual && sameGuid(actual->providerKey, GuardProviderKey) &&
            actual->flags == FWPM_PROVIDER_FLAG_PERSISTENT && actual->serviceName &&
            std::wcscmp(actual->serviceName, L"DevourVpnAgent") == 0 &&
            sameBlob(actual->providerData, ProviderMarker);
    });
    if (result == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND) && createIfAbsent) {
        const auto expected = makeGuardProvider();
        result = native.addProvider(engine, expected, createIfAbsent);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1034U, result);
    } else {
        if (result != ERROR_SUCCESS) return awgNativeFailure(1032U, result);
        if (!matches) return awgNativeFailure(1033U);
    }
    matches = false;
    result = native.readSubLayer(engine, GuardSubLayerKey, [&](const FWPM_SUBLAYER0* actual) {
        matches = actual && sameGuid(actual->subLayerKey, GuardSubLayerKey) &&
            actual->flags == FWPM_SUBLAYER_FLAG_PERSISTENT && actual->providerKey &&
            sameGuid(*actual->providerKey, GuardProviderKey) &&
            sameBlob(actual->providerData, SubLayerMarker);
    });
    if (result == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) && createIfAbsent) {
        const auto expected = makeGuardSubLayer();
        result = native.addSubLayer(engine, expected, createIfAbsent);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1037U, result);
    } else {
        if (result != ERROR_SUCCESS) return awgNativeFailure(1035U, result);
        if (!matches) return awgNativeFailure(1036U);
    }
    return true;
}

[[nodiscard]] bool ensureManagedAwgGuardMetadata(
    IWindowsManagedAwgEndpointNativeApi& native, PSECURITY_DESCRIPTOR security) noexcept
{
    HANDLE engine = nullptr;
    DWORD result = native.openMetadataEngine(engine);
    if (result != ERROR_SUCCESS) return awgNativeFailure(1030U, result);
    std::unique_ptr<void, CloseAwgEngine> engineGuard(engine, CloseAwgEngine{&native});
    result = native.begin(engine);
    if (result != ERROR_SUCCESS) return awgNativeFailure(1031U, result);
    if (!managedAwgGuardMetadata(native, engine, security)) {
        native.abort(engine);
        return false;
    }
    result = native.commit(engine);
    if (result != ERROR_SUCCESS) {
        (void)awgNativeFailure(1038U, result);
        native.abort(engine);
        return false;
    }
    // Read committed bytes before any helper can launch. Empty containers may
    // remain after a later start failure; they contain no PERMIT or BLOCK.
    return managedAwgGuardMetadata(native, engine);
}

[[nodiscard]] std::optional<std::string> managedAwgHeldFileSha256(const HANDLE file)
{
    // Match ProcessIdentity's image bound without retaining the full helper in
    // memory. Hash the already pinned handle so the native read error is exact.
    constexpr std::uint64_t maximumBytes = 256U * 1024U * 1024U;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size)) {
        const DWORD status = GetLastError();
        (void)awgNativeFailure(1026U, status); return std::nullopt;
    }
    if (size.QuadPart < 0 || static_cast<std::uint64_t>(size.QuadPart) > maximumBytes) {
        (void)awgNativeFailure(1027U); return std::nullopt;
    }
    const auto expectedBytes = static_cast<std::uint64_t>(size.QuadPart);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) {
        (void)awgNativeFailure(1006U); return std::nullopt;
    }
    std::array<std::uint8_t, 65536U> buffer{};
    std::uint64_t totalBytes = 0U;
    for (;;) {
        DWORD read = 0U;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            const DWORD status = GetLastError();
            (void)awgNativeFailure(1005U, status);
            return std::nullopt;
        }
        if (read == 0U) break;
        if (read > maximumBytes - totalBytes || totalBytes + read > expectedBytes) {
            (void)awgNativeFailure(1028U); return std::nullopt;
        }
        totalBytes += read;
        if (EVP_DigestUpdate(context.get(), buffer.data(), read) != 1) {
            (void)awgNativeFailure(1006U); return std::nullopt;
        }
    }
    if (!GetFileSizeEx(file, &size)) {
        const DWORD status = GetLastError();
        (void)awgNativeFailure(1026U, status); return std::nullopt;
    }
    if (totalBytes != expectedBytes || size.QuadPart < 0 || static_cast<std::uint64_t>(size.QuadPart) != expectedBytes) {
        (void)awgNativeFailure(1028U); return std::nullopt;
    }
    std::array<std::uint8_t, 32U> hash{};
    unsigned int length = 0U;
    if (EVP_DigestFinal_ex(context.get(), hash.data(), &length) != 1 || length != hash.size()) {
        (void)awgNativeFailure(1006U); return std::nullopt;
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string digest;
    for (const auto byte : hash) { digest += hex[byte >> 4U]; digest += hex[byte & 15U]; }
    return digest;
}
}

WindowsManagedAwgEndpointPermit::WindowsManagedAwgEndpointPermit()
    : WindowsManagedAwgEndpointPermit(std::make_shared<SystemManagedAwgEndpointNativeApi>()) {}
WindowsManagedAwgEndpointPermit::WindowsManagedAwgEndpointPermit(
    std::shared_ptr<IWindowsManagedAwgEndpointNativeApi> native)
    : state_(std::make_unique<State>())
{
    if (!native) throw std::invalid_argument("managed AWG endpoint native API is required");
    state_->native = std::move(native);
}
WindowsManagedAwgEndpointPermit::~WindowsManagedAwgEndpointPermit()
{
    (void)remove();
}

std::optional<std::string> WindowsManagedAwgEndpointPermit::inspectApplicationId(
    const std::filesystem::path& helper, const std::string_view expectedHash) noexcept
{
    try {
        const auto actualHash = fileSha256(helper);
        if (!actualHash || !sha256Equals(*actualHash, expectedHash)) return std::nullopt;
        std::vector<std::uint8_t> appId;
        if (state_->native->applicationId(helper, appId) != ERROR_SUCCESS || appId.empty() || appId.size() > 4096U)
            return std::nullopt;
        const auto hash = profile::sha256(std::string_view(reinterpret_cast<const char*>(appId.data()), appId.size()));
        if (!hash) return std::nullopt;
        constexpr char hex[] = "0123456789abcdef"; std::string digest;
        for (const auto byte : *hash) { digest += hex[byte >> 4U]; digest += hex[byte & 15U]; }
        return digest;
    } catch (...) { return std::nullopt; }
}
std::optional<std::string> WindowsManagedAwgEndpointPermit::applicationIdDigest() noexcept
{
    std::scoped_lock lock(state_->mutex);
    try {
        if (!state_->registration) return std::nullopt;
        const auto& app = state_->registration->filter.conditions.back().applicationId;
        if (app.empty()) return std::nullopt;
        const auto hash = profile::sha256(std::string_view(reinterpret_cast<const char*>(app.data()), app.size()));
        if (!hash) return std::nullopt;
        constexpr char hex[] = "0123456789abcdef"; std::string digest;
        for (const auto byte : *hash) { digest += hex[byte >> 4U]; digest += hex[byte & 15U]; }
        return digest;
    } catch (...) { return std::nullopt; }
}

bool WindowsManagedAwgEndpointPermit::arm(const std::filesystem::path& helper,
    const std::string_view helperSha256, const WireGuardEndpoint& endpoint,
    const std::uint64_t generation, const std::string_view operationId) noexcept
{
    return armAtPriority(helper, helperSha256, endpoint, generation, operationId, 12U);
}

bool WindowsManagedAwgEndpointPermit::armForRoutingRules(const std::filesystem::path& helper,
    const std::string_view helperSha256, const WireGuardEndpoint& endpoint,
    const std::uint64_t generation, const std::string_view operationId) noexcept
{
    return armAtPriority(helper, helperSha256, endpoint, generation, operationId, 19U);
}

bool WindowsManagedAwgEndpointPermit::armAtPriority(const std::filesystem::path& helper,
    const std::string_view helperSha256, const WireGuardEndpoint& endpoint,
    const std::uint64_t generation, const std::string_view operationId, const std::uint8_t weight) noexcept
{
    std::scoped_lock lock(state_->mutex);
    if (state_->engine || generation == 0U || operationId.size() != 36U ||
        !helper.is_absolute() || helper != helper.lexically_normal() ||
        !isCanonicalSha256(helperSha256) || endpoint.port == 0U ||
        !isValidWireGuardEndpointAddress(endpoint.address)) return awgNativeFailure(1000U);
    try {
        for (std::size_t i = 0U; i < operationId.size(); ++i) {
            const auto c = operationId[i];
            if (i == 8U || i == 13U || i == 18U || i == 23U) { if (c != '-') return awgNativeFailure(1001U); }
            else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return awgNativeFailure(1001U);
        }
        for (auto parent = helper; !parent.empty(); parent = parent.parent_path()) {
            const auto attributes = GetFileAttributesW(parent.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES) {
                const DWORD status = GetLastError();
                return awgNativeFailure(1002U, status);
            }
            if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return awgNativeFailure(1003U);
            if (parent == parent.root_path()) break;
        }
        HANDLE held = CreateFileW(helper.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (held == INVALID_HANDLE_VALUE) {
            const DWORD status = GetLastError();
            return awgNativeFailure(1004U, status);
        }
        std::unique_ptr<void, CloseAwgFile> heldGuard(held);
        const auto digest = managedAwgHeldFileSha256(held);
        if (!digest) return awgNativeFailure(1006U);
        if (!sha256Equals(*digest, helperSha256)) return awgNativeFailure(1007U);
        std::vector<std::uint8_t> appId;
        DWORD result = state_->native->applicationId(helper, appId);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1008U, result);
        if (appId.empty() || appId.size() > 4096U) return awgNativeFailure(1009U);
        auto registration = std::make_shared<ManagedAwgEndpointRegistration>();
        const auto family = endpoint.address.family;
        registration->endpoint = endpoint;
        registration->filter = makeFilter(family == WireGuardAddressFamily::Ipv4
            ? WindowsWfpGuardFilterRole::EndpointIpv4 : WindowsWfpGuardFilterRole::EndpointIpv6,
            family, WindowsWfpGuardAction::Permit, weight, false, generation,
            {addressCondition(endpoint.address, family == WireGuardAddressFamily::Ipv4 ? 32U : 128U),
             integerCondition(WindowsWfpGuardConditionKind::IpProtocol, UdpProtocol),
             integerCondition(WindowsWfpGuardConditionKind::RemotePort, endpoint.port),
             WindowsWfpGuardCondition{.kind = WindowsWfpGuardConditionKind::ApplicationId,
                .applicationId = std::move(appId)}});
        const std::array<std::uint8_t, 8U> magic{'R','B','A','W','G','E','0','1'};
        std::copy(magic.begin(), magic.end(), registration->tag.begin());
        for (std::size_t i = 0; i < 8U; ++i) registration->tag[8U + i] = static_cast<std::uint8_t>(generation >> (i * 8U));
        std::copy(operationId.begin(), operationId.end(), registration->tag.begin() + 16U);
        result = state_->native->createGuid(registration->provider);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1011U, result);
        result = state_->native->createGuid(registration->key);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1012U, result);
        SecurityDescriptor descriptor;
        if (!descriptor.create(1014U)) return false;
        if (!ensureManagedAwgGuardMetadata(*state_->native, descriptor.get())) return false;
        HANDLE engine = nullptr;
        result = state_->native->openDynamicEngine(engine);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1013U, result);
        std::unique_ptr<void, CloseAwgEngine> engineGuard(engine, CloseAwgEngine{state_->native.get()});
        FWPM_PROVIDER0 provider{};
        provider.providerKey = registration->provider;
        provider.displayData.name = const_cast<wchar_t*>(L"Devour managed AWG dynamic endpoint");
        result = state_->native->begin(engine);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1015U, result);
        // Record the primary failing DWORD before abort/engine-close can change
        // thread error state; every provider/filter is owned by this session.
        const auto failTransaction = [&](const std::uint32_t step, const DWORD status) noexcept {
            (void)awgNativeFailure(step, status);
            state_->native->abort(engine);
            return false;
        };
        // A guard cleanup may have run after metadata publication. Read the
        // exact dependencies under the SAME transaction that adds our filter;
        // once committed, BFE prevents their deletion while it references them.
        if (!managedAwgGuardMetadata(*state_->native, engine)) {
            state_->native->abort(engine);
            return false;
        }
        result = state_->native->addProvider(engine, provider, descriptor.get());
        if (result != ERROR_SUCCESS) return failTransaction(1016U, result);
        OwnedFwpmFilter filter(registration->filter, endpoint);
        configureManagedAwgFilter(filter, *registration);
        result = state_->native->addFilter(engine, filter.get(), descriptor.get());
        if (result != ERROR_SUCCESS) return failTransaction(1017U, result);
        {
            // An enumerator that sees the committed dynamic filter must also
            // see its exact registration. Publish under the same mutex used
            // by recognition, fence the commit, and roll back failed publish.
            std::scoped_lock registryLock(managedAwgRegistrationMutex);
            managedAwgRegistrations.push_back(registration);
            result = state_->native->commit(engine);
            if (result != ERROR_SUCCESS) {
                std::erase(managedAwgRegistrations, registration);
                return failTransaction(1018U, result);
            }
            state_->engine = engineGuard.release();
            state_->helperFile = heldGuard.release();
            state_->registration = registration;
        }
        bool matches = false;
        result = state_->native->readFilter(engine, registration->key,
            [&](const FWPM_FILTER0* actual) { matches = actual && sameFilter(*actual, filter.get()); });
        if (result != ERROR_SUCCESS) return awgNativeFailure(1019U, result);
        if (!matches) return awgNativeFailure(1020U);
        return managedAwgGuardMetadata(*state_->native, engine);
    } catch (...) { return awgNativeFailure(1021U); }
}

bool WindowsManagedAwgEndpointPermit::observe() noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!state_->engine || !state_->registration) return awgNativeFailure(1022U);
        bool matches = false;
        OwnedFwpmFilter expected(state_->registration->filter, state_->registration->endpoint);
        configureManagedAwgFilter(expected, *state_->registration);
        const DWORD result = state_->native->readFilter(state_->engine, state_->registration->key,
            [&](const FWPM_FILTER0* actual) { matches = actual && sameFilter(*actual, expected.get()); });
        if (result != ERROR_SUCCESS) return awgNativeFailure(1023U, result);
        if (!matches) return awgNativeFailure(1024U);
        return managedAwgGuardMetadata(*state_->native, state_->engine);
    } catch (...) { return awgNativeFailure(1021U); }
}

bool WindowsManagedAwgEndpointPermit::remove() noexcept
{
    std::scoped_lock lock(state_->mutex);
    if (state_->engine) {
        const DWORD result = state_->native->closeEngine(state_->engine);
        if (result != ERROR_SUCCESS) return awgNativeFailure(1025U, result);
    }
    state_->engine = nullptr;
    if (state_->helperFile != INVALID_HANDLE_VALUE) CloseHandle(state_->helperFile);
    state_->helperFile = INVALID_HANDLE_VALUE;
    { std::scoped_lock registryLock(managedAwgRegistrationMutex);
      std::erase(managedAwgRegistrations, state_->registration); }
    state_->registration.reset();
    return true;
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsWfpXrayEndpointPermits(
    const WireGuardEndpoint& endpoint, const std::uint64_t underlayLuid,
    const std::span<const std::uint8_t> applicationId, const SplitTunnelMode directMode,
    const std::span<const std::uint8_t> serviceIdentity, const bool udpOnly)
{
    if ((directMode != SplitTunnelMode::Off && directMode != SplitTunnelMode::Include &&
            directMode != SplitTunnelMode::Exclude) || !underlayLuid || !endpoint.port ||
        !isValidWireGuardEndpointAddress(endpoint.address) ||
        applicationId.empty() || applicationId.size() > 4096U || serviceIdentity.size() > 4096U ||
        (directMode != SplitTunnelMode::Off && serviceIdentity.empty())) return std::nullopt;
    const auto endpointFamily = endpoint.address.family;
    std::vector<WindowsWfpGuardFilter> filters;
    for (const auto protocol : {std::uint8_t{6U}, UdpProtocol}) {
        if (udpOnly && protocol != UdpProtocol) continue;
        appendDynamicInterfacePermitPair(filters, makeFilter(
            endpointFamily == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::EndpointIpv4 : WindowsWfpGuardFilterRole::EndpointIpv6,
            endpointFamily, WindowsWfpGuardAction::Permit, 12U, false, underlayLuid,
            {interfaceCondition(underlayLuid),
             addressCondition(endpoint.address, endpointFamily == WireGuardAddressFamily::Ipv4 ? 32U : 128U),
             integerCondition(WindowsWfpGuardConditionKind::IpProtocol, protocol),
             integerCondition(WindowsWfpGuardConditionKind::RemotePort, endpoint.port),
             WindowsWfpGuardCondition{.kind = WindowsWfpGuardConditionKind::ApplicationId,
                .applicationId = {applicationId.begin(), applicationId.end()}}}));
    }
    if (directMode != SplitTunnelMode::Off) {
        // Freedom sockets are opened by this pinned engine, not by the
        // originating application. Both their source and next hop must be
        // on the proved physical interface, never on any TUN or fallback.
        // Selected destinations (12) and retained LAN isolation (14) must
        // still block these broad direct sockets in both split modes.
        for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6})
            appendDynamicInterfacePermitPair(filters, makeFilter(
                family == WireGuardAddressFamily::Ipv4 ? WindowsWfpGuardFilterRole::EndpointIpv4
                    : WindowsWfpGuardFilterRole::EndpointIpv6,
                family, WindowsWfpGuardAction::Permit, 11U, false, underlayLuid,
                {interfaceCondition(underlayLuid), localInterfaceCondition(underlayLuid),
                 WindowsWfpGuardCondition{.kind = WindowsWfpGuardConditionKind::ApplicationId,
                    .applicationId = {applicationId.begin(), applicationId.end()}}}));
        // An interface index may be recycled immediately after a socket's
        // last userspace identity check. Independent ALE blocks hold the
        // pinned child to the anchored physical LUID for its whole lifetime.
        // A response's absent next hop does not satisfy a numeric inequality;
        // the separately proved response permits remain interface-bound.
        for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
            for (const auto kind : {WindowsWfpGuardConditionKind::NextHopInterfaceNotEqual,
                    WindowsWfpGuardConditionKind::LocalInterfaceNotEqual}) {
                auto block = makeFilter(family == WireGuardAddressFamily::Ipv4
                    ? WindowsWfpGuardFilterRole::EndpointIpv4 : WindowsWfpGuardFilterRole::EndpointIpv6,
                    family, WindowsWfpGuardAction::Block, 15U, false, underlayLuid,
                    {integerCondition(kind, underlayLuid),
                     WindowsWfpGuardCondition{.kind = WindowsWfpGuardConditionKind::ApplicationId,
                        .applicationId = {applicationId.begin(), applicationId.end()}}});
                block.maximumWeight = true;
                filters.push_back(std::move(block));
            }
        }
    }
    if (!serviceIdentity.empty())
        for (auto& filter : filters) filter.conditions.push_back({.kind = WindowsWfpGuardConditionKind::UserIdentity,
            .userSecurityDescriptor = {serviceIdentity.begin(), serviceIdentity.end()}});
    return filters;
}

struct WindowsXrayEndpointPermit::State {
    std::mutex mutex;
    CoexistencePermitSession permits{true};
    CoexistencePermitSession lanRules;
    bool armed{false};
    bool udpOnly{false};
    std::filesystem::path executable;
    std::string executableHash;
    WireGuardEndpoint endpoint;
    std::uint64_t underlayLuid{0U};
    std::vector<std::uint8_t> applicationId;
    std::vector<std::uint8_t> serviceIdentity;
};

WindowsXrayEndpointPermit::WindowsXrayEndpointPermit() : state_(std::make_unique<State>()) {}
WindowsXrayEndpointPermit::~WindowsXrayEndpointPermit() { (void)remove(); }

bool WindowsXrayEndpointPermit::arm(const std::filesystem::path& executable,
    const std::string_view expectedSha256, const WireGuardEndpoint& endpoint,
    const std::uint64_t underlayLuid, const SplitTunnelMode directMode) noexcept
{
    return armInternal(executable, expectedSha256, endpoint, underlayLuid, directMode, false);
}

bool WindowsXrayEndpointPermit::armUdp(const std::filesystem::path& executable,
    const std::string_view expectedSha256, const WireGuardEndpoint& endpoint,
    const std::uint64_t underlayLuid, const SplitTunnelMode directMode) noexcept
{
    return armInternal(executable, expectedSha256, endpoint, underlayLuid, directMode, true);
}

bool WindowsXrayEndpointPermit::armInternal(const std::filesystem::path& executable,
    const std::string_view expectedSha256, const WireGuardEndpoint& endpoint,
    const std::uint64_t underlayLuid, const SplitTunnelMode directMode, const bool udpOnly) noexcept
{
    try {
        const std::scoped_lock lock(state_->mutex);
        if ((state_->armed && (state_->udpOnly != udpOnly || state_->executable != executable ||
                state_->executableHash != expectedSha256 || state_->endpoint != endpoint ||
                state_->underlayLuid != underlayLuid)) ||
            !executable.is_absolute() || executable != executable.lexically_normal() ||
            !isCanonicalSha256(expectedSha256)) return false;
        for (auto parent = executable; !parent.empty(); parent = parent.parent_path()) {
            const auto attributes = GetFileAttributesW(parent.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
            if (parent == parent.root_path()) break;
        }
        // Keep the verified image immutable while the endpoint-only and
        // active filter sets are exchanged in a native WFP transaction.
        const HANDLE held = CreateFileW(executable.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (held == INVALID_HANDLE_VALUE) return false;
        auto file = std::shared_ptr<void>(held, CloseAwgFile{});
        const auto digest = fileSha256(executable);
        if (!digest || !sha256Equals(*digest, expectedSha256)) return false;
        FwpmOwnedMemory<FWP_BYTE_BLOB> applicationId;
        if (FwpmGetAppIdFromFileName0(executable.c_str(), applicationId.output()) != ERROR_SUCCESS ||
            !applicationId.get() || !applicationId.get()->data) return false;
        PSECURITY_DESCRIPTOR rawIdentity = nullptr;
        ULONG identityBytes = 0U;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;CC;;;SY)",
                SDDL_REVISION_1, &rawIdentity, &identityBytes) || !rawIdentity || !identityBytes) return false;
        const std::unique_ptr<void, decltype(&LocalFree)> identity(rawIdentity, &LocalFree);
        const auto filters = makeWindowsWfpXrayEndpointPermits(endpoint, underlayLuid,
            {applicationId.get()->data, applicationId.get()->size}, directMode,
            {static_cast<const std::uint8_t*>(rawIdentity), identityBytes}, udpOnly);
        if (!filters) return false;
        state_->executable = executable;
        state_->executableHash = expectedSha256;
        state_->endpoint = endpoint;
        state_->underlayLuid = underlayLuid;
        state_->udpOnly = udpOnly;
        const auto* serviceBytes = static_cast<const std::uint8_t*>(rawIdentity);
        state_->applicationId.assign(applicationId.get()->data, applicationId.get()->data + applicationId.get()->size);
        state_->serviceIdentity.assign(serviceBytes, serviceBytes + identityBytes);
        if (!state_->permits.replace(*filters, {std::move(file)})) return false;
        state_->armed = true;
        return true;
    } catch (...) { return false; }
}

bool WindowsXrayEndpointPermit::observe() noexcept
{
    try {
        const std::scoped_lock lock(state_->mutex);
        return state_->armed && state_->permits.observe() && state_->lanRules.observe();
    } catch (...) { return false; }
}

std::vector<WindowsWfpGuardFilter> makeWindowsWfpXrayLanBlocks(const std::uint64_t luid,
    const std::span<const WindowsRoutingRuleBlock> blocks, const std::span<const std::uint8_t> xrayApplicationId,
    const std::span<const std::uint8_t> serviceIdentity)
{
    std::vector<WindowsWfpGuardFilter> filters;
    const bool permitXray = !xrayApplicationId.empty() && !serviceIdentity.empty();
    filters.reserve(blocks.size() * (permitXray ? 2U : 1U));
    for (const auto& block : blocks) {
        const auto& prefix = block.prefix;
        std::vector<WindowsWfpGuardCondition> conditions{
            interfaceCondition(luid), addressCondition(prefix.address, prefix.prefixLength)};
        if (block.network != RoutingRuleNetwork::Any)
            conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::IpProtocol,
                block.network == RoutingRuleNetwork::Tcp ? TcpProtocol : UdpProtocol));
        if (permitXray) {
            // Only the pinned system engine can send a captured app-bypass
            // flow to this destination. Raw underlay traffic stays blocked.
            auto bypass = conditions;
            bypass.push_back({.kind = WindowsWfpGuardConditionKind::ApplicationId,
                .applicationId = {xrayApplicationId.begin(), xrayApplicationId.end()}});
            bypass.push_back({.kind = WindowsWfpGuardConditionKind::UserIdentity,
                .userSecurityDescriptor = {serviceIdentity.begin(), serviceIdentity.end()}});
            filters.push_back(makeFilter(prefix.address.family == WireGuardAddressFamily::Ipv4
                    ? WindowsWfpGuardFilterRole::EndpointIpv4 : WindowsWfpGuardFilterRole::EndpointIpv6,
                prefix.address.family, WindowsWfpGuardAction::Permit, 21U, false, luid, std::move(bypass), prefix));
        }
        filters.push_back(makeFilter(prefix.address.family == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::RoutingBlockIpv4 : WindowsWfpGuardFilterRole::RoutingBlockIpv6,
            prefix.address.family, WindowsWfpGuardAction::Block, 20U, false, luid, std::move(conditions), prefix));
    }
    return filters;
}

bool WindowsXrayEndpointPermit::setLanRoutingBlocks(const std::uint64_t luid,
    const std::span<const WindowsRoutingRuleBlock> blocks, const bool permitXray) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!blocks.empty() && (!state_->armed || !luid || state_->underlayLuid != luid)) return false;
        if (!permitXray) return state_->lanRules.replace(makeWindowsWfpXrayLanBlocks(luid, blocks), {});
        if (state_->applicationId.empty() || state_->serviceIdentity.empty()) return false;
        return state_->lanRules.replace(makeWindowsWfpXrayLanBlocks(luid, blocks,
            state_->applicationId, state_->serviceIdentity), {});
    } catch (...) { return false; }
}

bool WindowsXrayEndpointPermit::remove() noexcept
{
    try {
        const std::scoped_lock lock(state_->mutex);
        if (!state_->lanRules.close() || !state_->permits.close()) return false;
        state_->armed = false;
        return true;
    } catch (...) { return false; }
}

WindowsWfpGuardFilterScope windowsWfpGuardRoleScope(
    const WindowsWfpGuardFilterRole role) noexcept
{
    switch (role) {
    case WindowsWfpGuardFilterRole::TunnelIpv4:
    case WindowsWfpGuardFilterRole::TunnelIpv6:
    case WindowsWfpGuardFilterRole::EndpointIpv4:
    case WindowsWfpGuardFilterRole::EndpointIpv6:
    case WindowsWfpGuardFilterRole::LanTunnelIpv4:
    case WindowsWfpGuardFilterRole::LanEndpointIpv4:
    case WindowsWfpGuardFilterRole::LanEndpointIpv6:
    case WindowsWfpGuardFilterRole::BypassPermitIpv4:
    case WindowsWfpGuardFilterRole::BypassDnsBlockIpv4:
    case WindowsWfpGuardFilterRole::InverseTunnelIpv4:
    case WindowsWfpGuardFilterRole::InverseTunnelIpv6:
    case WindowsWfpGuardFilterRole::ApplicationTunnelIpv4:
    case WindowsWfpGuardFilterRole::ApplicationTunnelIpv6:
    case WindowsWfpGuardFilterRole::RoutingDirectIpv4:
    case WindowsWfpGuardFilterRole::RoutingDirectResponseIpv4:
    case WindowsWfpGuardFilterRole::RoutingDirectDnsBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyBlockIpv6:
    case WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv6:
    case WindowsWfpGuardFilterRole::RoutingProxyResponseIpv4:
    case WindowsWfpGuardFilterRole::RoutingProxyResponseIpv6:
    case WindowsWfpGuardFilterRole::RoutingBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingBlockIpv6:
    case WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv4:
    case WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv6:
        return WindowsWfpGuardFilterScope::Tunnel;
    case WindowsWfpGuardFilterRole::LanBlockIpv4:
    case WindowsWfpGuardFilterRole::InverseBlockIpv4:
    case WindowsWfpGuardFilterRole::InverseBlockIpv6:
    case WindowsWfpGuardFilterRole::ApplicationBlockIpv4:
    case WindowsWfpGuardFilterRole::ApplicationBlockIpv6:
    case WindowsWfpGuardFilterRole::ApplicationBypassIpv4:
    case WindowsWfpGuardFilterRole::ApplicationBypassIpv6:
    case WindowsWfpGuardFilterRole::ApplicationComplementBlockIpv4:
    case WindowsWfpGuardFilterRole::ApplicationComplementBlockIpv6:
    case WindowsWfpGuardFilterRole::ApplicationLoopbackIpv4:
    case WindowsWfpGuardFilterRole::ApplicationLoopbackIpv6:
    case WindowsWfpGuardFilterRole::ApplicationDhcpIpv4:
    case WindowsWfpGuardFilterRole::ApplicationDhcpIpv6:
        return WindowsWfpGuardFilterScope::LanPolicy;
    case WindowsWfpGuardFilterRole::LoopbackIpv4:
    case WindowsWfpGuardFilterRole::LoopbackIpv6:
    case WindowsWfpGuardFilterRole::DhcpIpv4:
    case WindowsWfpGuardFilterRole::DhcpIpv6:
    case WindowsWfpGuardFilterRole::BlockIpv4:
    case WindowsWfpGuardFilterRole::BlockIpv6:
        return WindowsWfpGuardFilterScope::Global;
    }

    return WindowsWfpGuardFilterScope::Global;
}

void detail::runWindowsWfpNetworkNotification(std::mutex& nativeMutex, const std::atomic<bool>& interrupted,
    const std::function<void()>& ordinaryRefresh) noexcept
{
    try {
        if (interrupted.load(std::memory_order_acquire)) return;
        const std::lock_guard lock(nativeMutex);
        // Check again after admission. Queued pre-Stop notifications must not
        // start another BFE teardown under this lease; the independent Stop
        // and each interrupted reconcile already perform the exact sweep.
        // After a later reset this callback may only refresh current state.
        if (interrupted.load(std::memory_order_acquire)) return;
        ordinaryRefresh();
    } catch (...) {}
}

bool detail::visitWindowsWfpGuardFilterProjection(const WindowsWfpGuardFilter& filter,
    const std::function<bool(const FWPM_FILTER0&)>& visitor) noexcept
{
    try {
        if (!visitor) return false;
        OwnedFwpmFilter native(filter, {});
        return visitor(native.get());
    } catch (...) { return false; }
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsWfpDirectLanPermits(
    const WindowsDirectLanPolicy& policy, const bool routingRules, const bool routedPrivate)
{
    if (!policy.underlayLuid || policy.prefixes.size() > MaximumWindowsDirectLanPrefixes) return std::nullopt;
    auto prefixes = policy.prefixes;
    using Family = WireGuardAddressFamily;
    if (routingRules && routedPrivate) {
        // The signed LAN-enabled payload profile omits these private routes.
        // Authorize their ordinary route only on the verified physical leg.
        constexpr WireGuardIpPrefix privateLan[] = {
            {{Family::Ipv4, {10U}}, 8U}, {{Family::Ipv4, {172U, 16U}}, 12U},
            {{Family::Ipv4, {192U, 168U}}, 16U}, {{Family::Ipv6, {252U}}, 7U},
        };
        for (const auto& prefix : privateLan) {
            if (std::ranges::find(prefixes, prefix) == prefixes.end()) prefixes.push_back(prefix);
        }
    }
    std::vector<WindowsWfpGuardFilter> filters;
    for (const auto& prefix : prefixes) {
        const auto family = prefix.address.family;
        const auto bits = family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
        if ((family != WireGuardAddressFamily::Ipv4 && family != WireGuardAddressFamily::Ipv6) ||
            !prefix.prefixLength || prefix.prefixLength >= bits ||
            !direct_lan_detail::ordinaryUnicast(prefix.address) ||
            (!routingRules && !wireGuardIpPrefixIsLocalLan(prefix)) ||
            direct_lan_detail::network(prefix.address, prefix.prefixLength) != prefix) return std::nullopt;
        // Supplemental dynamic identity only: the historical Lan* roles and
        // ownership tags continue to describe the independent nested VPN.
        appendDynamicInterfacePermitPair(filters, makeFilter(family == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6,
            family, WindowsWfpGuardAction::Permit, 16U, false, policy.underlayLuid,
            {localInterfaceCondition(policy.underlayLuid), interfaceCondition(policy.underlayLuid),
                addressCondition(prefix.address, prefix.prefixLength)}));
        // A tunnel resolver can overlap the physical subnet. Its exact host
        // route normally wins, but route loss must never leak DNS while the
        // next health observation is pending. Both UDP and TCP are covered.
        appendDynamicInterfacePermitPair(filters, makeFilter(family == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6,
            family, WindowsWfpGuardAction::Block, 17U, false, policy.underlayLuid,
            {localInterfaceCondition(policy.underlayLuid), interfaceCondition(policy.underlayLuid),
                addressCondition(prefix.address, prefix.prefixLength),
                integerCondition(WindowsWfpGuardConditionKind::RemotePort, DnsPort)}));
    }
    if (routingRules) {
        constexpr WireGuardIpPrefix discovery[] = {
            {{Family::Ipv4, {169U, 254U}}, 16U},
            {{Family::Ipv4, {224U, 0U, 0U}}, 24U},
            {{Family::Ipv4, {239U, 255U, 255U, 250U}}, 32U},
            {{Family::Ipv4, {255U, 255U, 255U, 255U}}, 32U},
            {{Family::Ipv6, {254U, 128U}}, 10U},
            {{Family::Ipv6, {255U, 1U}}, 16U},
            {{Family::Ipv6, {255U, 2U}}, 16U},
        };
        for (const auto& prefix : discovery) {
            if (std::ranges::find(prefixes, prefix) != prefixes.end()) continue;
            const auto family = prefix.address.family;
            const auto role = family == Family::Ipv4 ? WindowsWfpGuardFilterRole::TunnelIpv4
                                                    : WindowsWfpGuardFilterRole::TunnelIpv6;
            appendDynamicInterfacePermitPair(filters, makeFilter(role, family, WindowsWfpGuardAction::Permit,
                16U, false, policy.underlayLuid,
                {localInterfaceCondition(policy.underlayLuid), interfaceCondition(policy.underlayLuid),
                    addressCondition(prefix.address, prefix.prefixLength)}));
        }
    }
    return filters;
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsWfpTunnelDnsProtection(
    const std::span<const WindowsWfpGuardTunnel> tunnels)
{
    if (tunnels.size() > MaximumWindowsWfpGuardTunnels) return std::nullopt;
    std::vector<std::uint64_t> payload;
    for (const auto& tunnel : tunnels) {
        if (tunnel.interfaceLuid == 0U) return std::nullopt;
        if (!tunnel.endpointOnly && tunnel.lanRoutes.empty() && !tunnel.viaPrimary)
            payload.push_back(tunnel.interfaceLuid);
    }
    std::ranges::sort(payload);
    payload.erase(std::unique(payload.begin(), payload.end()), payload.end());
    std::vector<WindowsWfpGuardFilter> filters;
    if (payload.empty()) return filters;
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        for (const auto protocol : {6U, 17U}) {
            const auto role = family == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::BlockIpv4 : WindowsWfpGuardFilterRole::BlockIpv6;
            auto block = WindowsWfpGuardFilter{.role = role, .family = family,
                .action = WindowsWfpGuardAction::Block, .weight = 1U, .persistent = false,
                .conditions = {integerCondition(WindowsWfpGuardConditionKind::IpProtocol, protocol),
                    integerCondition(WindowsWfpGuardConditionKind::RemotePort, DnsPort)}};
            filters.push_back(block);
            auto local = block;
            local.role = family == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::LoopbackIpv4 : WindowsWfpGuardFilterRole::LoopbackIpv6;
            local.action = WindowsWfpGuardAction::Permit;
            local.weight = 15U;
            local.conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::Flags,
                FWP_CONDITION_FLAG_IS_LOOPBACK));
            filters.push_back(std::move(local));
            for (const auto luid : payload) {
                auto permit = block;
                permit.role = family == WireGuardAddressFamily::Ipv4
                    ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6;
                permit.action = WindowsWfpGuardAction::Permit;
                permit.weight = 15U;
                permit.scopeLuid = luid;
                // Source ownership alone cannot authorize physical egress
                // after route loss: both local and actual next-hop LUID
                // must still identify this live payload tunnel.
                permit.conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::LocalInterface, luid));
                permit.conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::NextHopInterface, luid));
                appendDynamicInterfacePermitPair(filters, std::move(permit));
            }
        }
    }
    return filters;
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsWfpTunnelIpv6Protection(
    const std::span<const WindowsWfpGuardTunnel> tunnels,
    const std::span<const std::uint64_t> limitedPayloads)
{
    if (tunnels.size() > MaximumWindowsWfpGuardTunnels || limitedPayloads.size() > tunnels.size())
        return std::nullopt;
    std::vector<WindowsWfpGuardFilter> filters;
    if (limitedPayloads.empty()) return filters;
    using Role = WindowsWfpGuardFilterRole;
    using Kind = WindowsWfpGuardConditionKind;
    constexpr auto family = WireGuardAddressFamily::Ipv6;
    filters.push_back(makeFilter(Role::BlockIpv6, family, WindowsWfpGuardAction::Block, 1U, false, 0U,
        {addressCondition(PublicIpv6Prefix.address, PublicIpv6Prefix.prefixLength)}));
    for (const auto& tunnel : tunnels) {
        if (!tunnel.interfaceLuid) return std::nullopt;
        if (!tunnel.endpointOnly)
            filters.push_back(makeFilter(Role::TunnelIpv6, family, WindowsWfpGuardAction::Permit, 15U, false,
                tunnel.interfaceLuid, {localInterfaceCondition(tunnel.interfaceLuid),
                    interfaceCondition(tunnel.interfaceLuid)}));
        if (tunnel.viaPrimary || tunnel.agentManagedEndpoint || tunnel.endpoint.address.family != family) continue;
        auto permit = makeFilter(Role::EndpointIpv6, family, WindowsWfpGuardAction::Permit, 15U, false,
            tunnel.interfaceLuid, {addressCondition(tunnel.endpoint.address, 128U),
                integerCondition(Kind::IpProtocol, tunnel.endpointTcp ? TcpProtocol : UdpProtocol),
                integerCondition(Kind::RemotePort, tunnel.endpoint.port)});
        if (tunnel.endpointUnderlayLuid) {
            permit.conditions.push_back(localInterfaceCondition(tunnel.endpointUnderlayLuid));
            permit.conditions.push_back({.kind = Kind::ApplicationId, .applicationId = tunnel.endpointApplicationId});
        }
        filters.push_back(std::move(permit));
    }
    if (std::ranges::any_of(limitedPayloads, [&](const auto luid) {
            return !std::ranges::any_of(tunnels, [luid](const auto& tunnel) { return tunnel.interfaceLuid == luid; });
        })) return std::nullopt;
    return filters;
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsWfpLanDnsPermits(
    const WindowsLanDnsBinding& binding, const std::span<const WindowsWfpLanDnsCaller> callers)
{
    if (!binding.interfaceLuid || !binding.interfaceIndex || binding.servers.empty() ||
        binding.servers.size() > MaximumWindowsLanDnsServers || binding.namespaces.empty() ||
        callers.size() != (binding.useRulesResolver ? 2U : 1U) ||
        std::ranges::any_of(callers, [](const auto& caller) {
            return caller.applicationId.empty() || caller.applicationId.size() > 8192U ||
                caller.userSecurityDescriptor.empty() || caller.userSecurityDescriptor.size() > 4096U;
        })) return {};
    std::vector<WindowsWfpGuardFilter> filters;
    for (const auto& address : binding.servers) {
        if (!direct_lan_detail::ordinaryUnicast(address)) return {};
        const auto family = address.family;
        const bool ipv4 = family == WireGuardAddressFamily::Ipv4;
        for (const auto& caller : callers) {
            for (const auto protocol : {TcpProtocol, UdpProtocol}) {
                // Dynamic and soft. This only replaces Devour's own DNS block
                // in each owned sublayer.
                appendDynamicInterfacePermitPair(filters, makeFilter(
                    ipv4 ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6,
                    family, WindowsWfpGuardAction::Permit, 18U, false, binding.interfaceLuid,
                    {localInterfaceCondition(binding.interfaceLuid), interfaceCondition(binding.interfaceLuid),
                        addressCondition(address, ipv4 ? 32U : 128U),
                        integerCondition(WindowsWfpGuardConditionKind::IpProtocol, protocol),
                        integerCondition(WindowsWfpGuardConditionKind::RemotePort, DnsPort),
                        {.kind = WindowsWfpGuardConditionKind::ApplicationId, .applicationId = caller.applicationId},
                        {.kind = WindowsWfpGuardConditionKind::UserIdentity,
                            .userSecurityDescriptor = caller.userSecurityDescriptor}}));
            }
        }
    }
    return filters;
}

std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsWfpForeignSplitPermits(
    const WindowsForeignVpnInventory& inventory,
    const std::span<const std::uint8_t> systemApplicationId,
    const std::span<const WindowsWfpForeignApplication> openVpnApplications)
{
    std::vector<WindowsWfpGuardFilter> permits;
    if (inventory.splitVpns.empty()) return permits;
    if (inventory.splitVpns.size() > 32U || inventory.underlayLuids.size() > 64U) return std::nullopt;
    for (const auto& vpn : inventory.splitVpns) {
        if (!vpn.interfaceLuid || vpn.routes.empty() || vpn.routes.size() > 256U ||
            vpn.outerTransports.empty() || vpn.outerTransports.size() > 64U ||
            windowsForeignRoutesCoverFamily(vpn.routes, WireGuardAddressFamily::Ipv4) ||
            windowsForeignRoutesCoverFamily(vpn.routes, WireGuardAddressFamily::Ipv6)) return std::nullopt;
        if (vpn.lanOnly && !std::ranges::all_of(vpn.routes, windowsForeignPrefixIsLanOnly)) return std::nullopt;
        for (const auto& prefix : vpn.routes) {
            const auto family = prefix.address.family;
            if ((family != WireGuardAddressFamily::Ipv4 && family != WireGuardAddressFamily::Ipv6) ||
                !prefix.prefixLength || prefix.prefixLength > (family == WireGuardAddressFamily::Ipv4 ? 32U : 128U))
                return std::nullopt;
            appendDynamicInterfacePermitPair(permits, makeFilter(family == WireGuardAddressFamily::Ipv4
                    ? WindowsWfpGuardFilterRole::TunnelIpv4 : WindowsWfpGuardFilterRole::TunnelIpv6,
                family, WindowsWfpGuardAction::Permit, 16U, false, vpn.interfaceLuid,
                {interfaceCondition(vpn.interfaceLuid), addressCondition(prefix.address, prefix.prefixLength)}));
        }
        for (const auto& outer : vpn.outerTransports) {
            const auto luid = outer.underlayLuid;
            if (outer.proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn) {
                if (!vpn.lanOnly || !vpn.openVpn || !outer.executablePath.is_absolute() || luid || outer.localPort ||
                    outer.ipProtocol || outer.endpoint.port ||
                    std::ranges::any_of(outer.endpoint.address.bytes, [](const auto byte) { return byte != 0U; })) return std::nullopt;
                const auto app = std::ranges::find_if(openVpnApplications, [&](const auto& candidate) {
                    return _wcsicmp(candidate.executablePath.c_str(), outer.executablePath.c_str()) == 0;
                });
                if (app == openVpnApplications.end() || app->imageProof == WindowsOpenVpnImageProof::Untrusted ||
                    app->applicationId.empty() || app->applicationId.size() > 4096U) return std::nullopt;
                // Exclude uses Devour's default; Include uses its ordinary
                // physical default. Neither needs a guessed endpoint permit.
                continue;
            }
            if (outer.proof == WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint) {
                if (!vpn.lanOnly || !vpn.openVpn || outer.executablePath.empty() || outer.localPort ||
                    outer.ipProtocol != 6U || !outer.endpoint.port || !luid ||
                    !direct_lan_detail::ordinaryUnicast(outer.endpoint.address) ||
                    std::ranges::find(inventory.ownedTunnelLuids, luid) == inventory.ownedTunnelLuids.end() ||
                    std::ranges::find(inventory.underlayLuids, luid) != inventory.underlayLuids.end() ||
                    std::ranges::any_of(inventory.splitVpns, [luid](const auto& item) { return item.interfaceLuid == luid; }))
                    return std::nullopt;
                const auto app = std::ranges::find_if(openVpnApplications, [&](const auto& candidate) {
                    return _wcsicmp(candidate.executablePath.c_str(), outer.executablePath.c_str()) == 0;
                });
                if (app == openVpnApplications.end() || app->imageProof == WindowsOpenVpnImageProof::Untrusted ||
                    app->applicationId.empty() || app->applicationId.size() > 4096U) return std::nullopt;
                // The ordinary Apps payload policy carries this flow. Its
                // observed nested socket grants no physical-interface permit.
                continue;
            }
            const bool lanUdp = outer.proof == WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp;
            if (!luid || std::ranges::find(inventory.underlayLuids, luid) == inventory.underlayLuids.end() ||
                std::ranges::any_of(inventory.splitVpns, [luid](const auto& item) {
                    return item.interfaceLuid == luid;
                }) || (!lanUdp && !direct_lan_detail::ordinaryUnicast(outer.endpoint.address))) return std::nullopt;
            const auto family = outer.endpoint.address.family;
            std::span<const std::uint8_t> application;
            bool portRequired = true;
            switch (outer.proof) {
            case WindowsForeignVpnTransportProof::WireGuardPeer:
                if (!vpn.kernelWireGuard || outer.ipProtocol != 17U || !outer.executablePath.empty()) return std::nullopt;
                application = systemApplicationId;
                break;
            case WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp:
            case WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp:
            case WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint: {
                if (!vpn.openVpn || outer.executablePath.empty()) return std::nullopt;
                if (lanUdp) {
                    if (!vpn.lanOnly || outer.ipProtocol != 17U || !outer.localPort || outer.endpoint.port ||
                        (outer.endpoint.address.family != WireGuardAddressFamily::Ipv4 &&
                         outer.endpoint.address.family != WireGuardAddressFamily::Ipv6) ||
                        std::ranges::any_of(outer.endpoint.address.bytes, [](const auto byte) { return byte != 0U; }))
                        return std::nullopt;
                    portRequired = false;
                } else if (outer.proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint) {
                    if (!vpn.lanOnly || (outer.ipProtocol != 6U && outer.ipProtocol != 17U) || outer.localPort)
                        return std::nullopt;
                } else if (outer.ipProtocol != 6U || outer.localPort) return std::nullopt;
                const auto app = std::ranges::find_if(openVpnApplications, [&](const auto& candidate) {
                    return _wcsicmp(candidate.executablePath.c_str(), outer.executablePath.c_str()) == 0;
                });
                if (app == openVpnApplications.end() || app->imageProof == WindowsOpenVpnImageProof::Untrusted ||
                    (outer.proof != WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
                     app->imageProof != WindowsOpenVpnImageProof::Protected)) return std::nullopt;
                application = app->applicationId;
                break;
            }
            case WindowsForeignVpnTransportProof::RasSstp:
                if (outer.ipProtocol != 6U || outer.endpoint.port != 443U || !outer.executablePath.empty()) return std::nullopt;
                application = systemApplicationId;
                break;
            case WindowsForeignVpnTransportProof::RasIkeV2:
                if (!outer.executablePath.empty()) return std::nullopt;
                if (outer.ipProtocol == 50U) { portRequired = false; if (outer.endpoint.port) return std::nullopt; }
                else if (outer.ipProtocol != 17U ||
                    (outer.endpoint.port != 500U && outer.endpoint.port != 4500U)) return std::nullopt;
                application = systemApplicationId;
                break;
            case WindowsForeignVpnTransportProof::Unverified: return std::nullopt;
            default: return std::nullopt;
            }
            if (application.empty() || application.size() > 4096U || (portRequired && !outer.endpoint.port))
                return std::nullopt;
            const auto role = family == WireGuardAddressFamily::Ipv4
                ? WindowsWfpGuardFilterRole::EndpointIpv4 : WindowsWfpGuardFilterRole::EndpointIpv6;
            std::vector<WindowsWfpGuardCondition> conditions{
                interfaceCondition(luid)};
            if (lanUdp) conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::LocalPort, outer.localPort));
            else conditions.push_back(addressCondition(outer.endpoint.address, family == WireGuardAddressFamily::Ipv4 ? 32U : 128U));
            conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::IpProtocol, outer.ipProtocol));
            if (portRequired) conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::RemotePort,
                outer.endpoint.port));
            conditions.push_back({.kind = WindowsWfpGuardConditionKind::ApplicationId,
                .applicationId = {application.begin(), application.end()}});
            appendDynamicInterfacePermitPair(permits, makeFilter(role, family, WindowsWfpGuardAction::Permit, 12U, false, luid,
                std::move(conditions)));
        }
    }
    return permits;
}

bool windowsWfpOwnedPolicySnapshotIsSafeToRemove(
    const WindowsWfpOwnedPolicySnapshot& snapshot) noexcept
{
    if (snapshot.providerPresent &&
        !snapshot.providerMarkerMatches) {
        return false;
    }
    if (snapshot.subLayerPresent &&
        (!snapshot.subLayerProviderKeyMatches ||
         !snapshot.subLayerMarkerMatches)) {
        return false;
    }
    return std::all_of(
        snapshot.filters.begin(),
        snapshot.filters.end(),
        [](const WindowsWfpOwnedPolicyFilterSnapshot& filter) {
            (void)filter.disabled;
            return filter.providerKeyMatches &&
                filter.subLayerKeyMatches &&
                (filter.ownershipTagMatches || filter.permitAction || filter.blockAction);
        });
}

bool windowsWfpOwnedBlockIsSafeToRemove(
    const WindowsWfpOwnedPolicySnapshot& boundary,
    const WindowsWfpOwnedPolicyFilterSnapshot& filter,
    const bool blockAction) noexcept
{
    return blockAction &&
        (!boundary.providerPresent || boundary.providerMarkerMatches) &&
        (!boundary.subLayerPresent || (boundary.subLayerProviderKeyMatches &&
            boundary.subLayerMarkerMatches)) &&
        filter.providerKeyMatches && filter.subLayerKeyMatches;
}

bool windowsWfpOwnedPermitIsSafeToRemove(const WindowsWfpOwnedPolicySnapshot& boundary,
    const WindowsWfpOwnedPolicyFilterSnapshot& filter, const bool liveRegistered) noexcept
{
    return !liveRegistered && windowsWfpOwnedBlockIsSafeToRemove(boundary, filter, true);
}

WindowsWfpGuardFilterEnumerationOptions
windowsWfpGuardFilterEnumerationOptions() noexcept
{
    return {
        .includeDisabled = true,
        .includeBootTime = true,
    };
}

bool windowsWfpGuardNeedsLifetimeBarrier(const WindowsWfpGuardDesiredState& desired) noexcept
{
    return std::ranges::any_of(desired.filters, [](const auto& filter) {
        return filter.action == WindowsWfpGuardAction::Block;
    });
}

bool recognizeWindowsWfpOwnedPolicyForRemoval(
    IWindowsWfpOwnedPolicyRemovalTransaction& transaction) noexcept
{
    try {
        if (!transaction.begin()) return false;
        const auto snapshot=transaction.loadExactlyOwnedPolicySnapshot();
        return snapshot && windowsWfpOwnedPolicySnapshotIsSafeToRemove(*snapshot);
        // No deletion/commit; native transaction destructor aborts read-only.
    } catch (...) { return false; }
}

bool removeWindowsWfpOwnedPolicyTransaction(
    IWindowsWfpOwnedPolicyRemovalTransaction& transaction) noexcept
{
    try {
        if (!transaction.begin()) {
            return false;
        }
        const auto snapshot = transaction.loadExactlyOwnedPolicySnapshot();
        return
            snapshot.has_value() &&
            windowsWfpOwnedPolicySnapshotIsSafeToRemove(*snapshot) &&
            transaction.deleteFilters() &&
            transaction.deleteSubLayer() &&
            transaction.deleteProvider() &&
            transaction.commit() &&
            transaction.verifyAbsent();
    } catch (...) {
        return false;
    }
}

bool reconcileWindowsWfpGuardPolicyTransaction(
    IWindowsWfpReconciliationTransaction& transaction,
    const WindowsWfpGuardDesiredState& requested,
    const bool createIfAbsent) noexcept
{
    try {
        if (transaction.blockingInterrupted()) return awgNativeFailure(2400U);
        if (!isCanonicalDesiredState(requested)) return awgNativeFailure(2401U);
        if (!transaction.begin()) return awgNativeFailure(2402U);
        const auto commit = [&transaction]() noexcept {
            if (transaction.blockingInterrupted()) return awgNativeFailure(2403U);
            if (!transaction.commit()) return awgNativeFailure(2404U);
            if (!transaction.blockingInterrupted()) return true;
            (void)transaction.removeInterruptedBlocks();
            return awgNativeFailure(2405U);
        };

        const auto status = transaction.providerStatus();
        if (status == WindowsWfpGuardProviderStatus::Foreign ||
            status == WindowsWfpGuardProviderStatus::Error) return awgNativeFailure(2406U);
        if (!transaction.subLayerIsOwned()) return awgNativeFailure(2407U);

        std::vector<WindowsWfpGuardFilterIdentity> installed;
        bool recognised = true;
        if (!transaction.collectOwnedFilters(installed, recognised)) return awgNativeFailure(2408U);
        if (!recognised) return awgNativeFailure(2409U);

        const auto retained = transaction.readLanRoutes(
            installed,
            status == WindowsWfpGuardProviderStatus::DisabledOwned);
        if (!retained) {
            return awgNativeFailure(2410U);
        }
        const auto retainedGlobal =
            transaction.readGlobalGuardEnabled(installed);
        if (!retainedGlobal) {
            return awgNativeFailure(2411U);
        }
        const auto merged =
            mergeRetainedPolicy(requested, *retained, *retainedGlobal);
        if (!merged) {
            return awgNativeFailure(2412U);
        }
        const auto& desired = *merged;

        if (!createIfAbsent &&
            status == WindowsWfpGuardProviderStatus::Absent) {
            return (desired.tunnels.empty() &&
                desired.retainedLanRoutes.empty() &&
                installed.empty() &&
                commit()) || awgNativeFailure(2413U);
        }

        if (status == WindowsWfpGuardProviderStatus::DisabledOwned) {
            if (!transaction.deleteFilters(installed)) return awgNativeFailure(2414U);
            if (!transaction.deleteSubLayer()) return awgNativeFailure(2415U);
            if (!transaction.deleteProvider()) return awgNativeFailure(2416U);
            installed.clear();
        }

        if (!transaction.addProviderAndSubLayer()) {
            return awgNativeFailure(2417U);
        }

        std::vector<WindowsWfpGuardFilterIdentity> keep;
        keep.reserve(desired.filters.size());
        auto installedIndex = installed;
        std::ranges::sort(installedIndex);
        for (const WindowsWfpGuardFilter& filter : desired.filters) {
            const auto identity = windowsWfpGuardFilterIdentity(filter);
            keep.push_back(identity);

            const bool present = std::ranges::binary_search(installedIndex, identity);
            if (present &&
                transaction.filterMatches(
                    filter,
                    filterTagEndpoint(desired, filter))) {
                continue;
            }
            if (present && !transaction.deleteFilter(identity)) {
                return awgNativeFailure(2418U);
            }
            if (!transaction.addFilter(
                    filter,
                    filterTagEndpoint(desired, filter))) {
                return awgNativeFailure(2419U);
            }
        }

        std::vector<WindowsWfpGuardFilterIdentity> stale;
        std::ranges::sort(keep);
        for (const auto& identity : installed) {
            const bool wanted = std::ranges::binary_search(keep, identity);
            if (!wanted) {
                stale.push_back(identity);
            }
        }
        if (!transaction.deleteFilters(stale)) {
            return awgNativeFailure(2420U);
        }

        return commit();
    } catch (...) {
        return awgNativeFailure(2421U);
    }
}

bool isValidWindowsBypassRoutes(
    const std::span<const WireGuardIpPrefix> routes) noexcept
{
    if (routes.empty() || routes.size() > MaximumSplitTunnelPrefixes) {
        return false;
    }
    SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude};
    policy.prefixes.reserve(routes.size());
    for (const auto& prefix : routes) {
        if (prefix.address.family != WireGuardAddressFamily::Ipv4 ||
            !isCanonicalAddress(prefix.address)) {
            return false;
        }
        policy.prefixes.push_back({
            .address = ipv4HostValue(prefix.address),
            .length = prefix.prefixLength,
        });
    }
    return isValidSplitTunnelPolicy(policy);
}

bool isValidWindowsLanRoutes(
    const std::span<const WireGuardIpPrefix> routes) noexcept
{
    if (routes.empty() || routes.size() > MaximumOpenVpnLanRoutes) {
        return false;
    }
    for (std::size_t index = 0U; index < routes.size(); ++index) {
        const auto& prefix = routes[index];
        const auto& bytes = prefix.address.bytes;
        if (prefix.address.family != WireGuardAddressFamily::Ipv4 ||
            !isCanonicalAddress(prefix.address) || prefix.prefixLength > 32U ||
            !((bytes[0] == 10U && prefix.prefixLength >= 8U) ||
              (bytes[0] == 172U && bytes[1] >= 16U && bytes[1] <= 31U &&
               prefix.prefixLength >= 12U) ||
              (bytes[0] == 192U && bytes[1] == 168U && prefix.prefixLength >= 16U)) ||
            (ipv4HostValue(prefix.address) & ipv4Mask(prefix.prefixLength)) !=
                ipv4HostValue(prefix.address)) {
            return false;
        }
        for (std::size_t previous = 0U; previous < index; ++previous) {
            if (prefixContains(routes[previous], prefix.address) ||
                prefixContains(prefix, routes[previous].address)) {
                return false;
            }
        }
    }
    return true;
}

std::array<std::uint8_t, WindowsWfpGuardMaximumOwnershipTagBytes>
windowsWfpGuardOwnershipTagBuffer(
    const WindowsWfpGuardFilter& filter,
    const WireGuardEndpoint& endpoint) noexcept
{
    std::array<std::uint8_t, WindowsWfpGuardMaximumOwnershipTagBytes> tag{};
    tag[0] = 'R';
    tag[1] = 'B';
    tag[2] = 'W';
    tag[3] = 'G';
    if (isRoutingRuleRole(filter.role)) tag[4] = 6U;
    else if (isApplicationRole(filter.role)) tag[4] = 5U;
    else if (isInverseRole(filter.role)) tag[4] = 4U;
    else tag[4] = isPrefixKeyedRole(filter.role) ? 3U : GuardTagSchemaVersion;
    tag[5] = static_cast<std::uint8_t>(filter.role);
    tag[6] = static_cast<std::uint8_t>(filter.family);
    tag[7] = static_cast<std::uint8_t>(
        windowsWfpGuardRoleScope(filter.role));
    writeUint64(tag, 8U, filter.scopeLuid);
    if (isApplicationRole(filter.role)) {
        const auto application = filterApplication(filter);
        if (const auto digest = profile::sha256(std::string_view(
                reinterpret_cast<const char*>(application.data()), application.size())))
            std::copy(digest->begin(), digest->end(), tag.begin() + 16);
        return tag;
    }
    tag[16] = static_cast<std::uint8_t>(endpoint.port & 0xffU);
    tag[17] = static_cast<std::uint8_t>(endpoint.port >> 8U);
    std::copy(
        endpoint.address.bytes.begin(),
        endpoint.address.bytes.end(),
        tag.begin() + 18);
    if (filter.lanPrefix) {
        tag[34] = filter.lanPrefix->prefixLength;
        std::copy_n(
            filter.lanPrefix->address.bytes.begin(),
            (isInverseRole(filter.role) || isRoutingRuleRole(filter.role)) ? 16U : 4U,
            tag.begin() + 36);
    }
    if (isLanRole(filter.role)) {
        for (const auto& condition : filter.conditions) {
            if (condition.kind == WindowsWfpGuardConditionKind::IpProtocol) {
                tag[35] = static_cast<std::uint8_t>(
                    condition.integerValue);
            }
        }
    }
    if (isRoutingRuleDestinationBlock(filter.role)) tag[35] = routingRuleBlockProtocol(filter);
    return tag;
}

std::size_t windowsWfpGuardOwnershipTagSize(
    const WindowsWfpGuardFilter& filter) noexcept
{
    return (isRetainedSplitRole(filter.role) || isRoutingRuleRole(filter.role)) ? WindowsWfpGuardMaximumOwnershipTagBytes : isPrefixKeyedRole(filter.role)
        ? WindowsWfpGuardOwnershipTagBytes
        : WindowsWfpGuardLegacyOwnershipTagBytes;
}

std::vector<std::uint8_t> windowsWfpGuardOwnershipTagBytes(
    const WindowsWfpGuardFilter& filter,
    const WireGuardEndpoint& endpoint)
{
    const auto tag = windowsWfpGuardOwnershipTagBuffer(filter, endpoint);
    return {
        tag.begin(),
        tag.begin() + static_cast<std::ptrdiff_t>(
            windowsWfpGuardOwnershipTagSize(filter))};
}

bool windowsWfpGuardOwnsTag(
    const std::span<const std::uint8_t> tag) noexcept
{
    return tag.size() >= 6U &&
        tag[0] == 'R' && tag[1] == 'B' &&
        tag[2] == 'W' && tag[3] == 'G' &&
        ((tag[4] == GuardTagSchemaVersion &&
          tag.size() == WindowsWfpGuardLegacyOwnershipTagBytes &&
          tag[5] < GuardFilterKeys.size()) ||
         (tag[4] == 3U &&
          tag.size() == WindowsWfpGuardOwnershipTagBytes &&
          !isInverseRole(static_cast<WindowsWfpGuardFilterRole>(tag[5])) &&
          !isRoutingRuleRole(static_cast<WindowsWfpGuardFilterRole>(tag[5])) &&
          isPrefixKeyedRole(
              static_cast<WindowsWfpGuardFilterRole>(tag[5]))) ||
         (tag[4] == 4U && tag.size() == WindowsWfpGuardMaximumOwnershipTagBytes &&
          isInverseRole(static_cast<WindowsWfpGuardFilterRole>(tag[5]))) ||
         (tag[4] == 5U && tag.size() == WindowsWfpGuardMaximumOwnershipTagBytes &&
          isApplicationRole(static_cast<WindowsWfpGuardFilterRole>(tag[5]))) ||
         (tag[4] == 6U && tag.size() == WindowsWfpGuardMaximumOwnershipTagBytes &&
          isRoutingRuleRole(static_cast<WindowsWfpGuardFilterRole>(tag[5])) &&
          tag[7] == static_cast<std::uint8_t>(WindowsWfpGuardFilterScope::Tunnel) &&
          (tag[35] == 0U || (isRoutingRuleDestinationBlock(static_cast<WindowsWfpGuardFilterRole>(tag[5])) &&
              (tag[35] == TcpProtocol || tag[35] == UdpProtocol)))));
}

std::array<std::uint8_t, 16> windowsWfpGuardFilterIdentity(
    const WindowsWfpGuardFilter& filter) noexcept
{
    const GUID key = filterKey(filter);
    std::array<std::uint8_t, 16> bytes{};
    static_assert(sizeof(key) == bytes.size());
    std::memcpy(bytes.data(), &key, bytes.size());
    return bytes;
}

namespace {
bool validRoutingPrefix(const WireGuardIpPrefix& prefix) noexcept
{
    const auto& address = prefix.address;
    if (address.family != WireGuardAddressFamily::Ipv4 && address.family != WireGuardAddressFamily::Ipv6)
        return false;
    const auto addressBits = address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    if (prefix.prefixLength > addressBits) return false;
    for (auto bit = unsigned(prefix.prefixLength); bit < 128U; ++bit) {
        if (address.bytes[bit / 8U] & (0x80U >> (bit % 8U))) return false;
    }
    return true;
}

bool routingPrefixContains(const WireGuardIpPrefix& prefix, const WireGuardIpAddress& address) noexcept
{
    if (prefix.address.family != address.family) return false;
    for (auto bit = 0U; bit < prefix.prefixLength; ++bit) {
        if ((prefix.address.bytes[bit / 8U] ^ address.bytes[bit / 8U]) & (0x80U >> (bit % 8U)))
            return false;
    }
    return true;
}

bool routingPrefixLess(const WireGuardIpPrefix& left, const WireGuardIpPrefix& right)
{
    if (left.address.family != right.address.family) return left.address.family < right.address.family;
    return prefixLess(left, right);
}

bool routingBlockLess(const WindowsRoutingRuleBlock& left, const WindowsRoutingRuleBlock& right)
{
    if (left.prefix == right.prefix)
        return std::tie(left.network, left.fallback) < std::tie(right.network, right.fallback);
    return routingPrefixLess(left.prefix, right.prefix);
}

bool normalizeRoutingRules(WindowsWfpGuardTunnel& tunnel)
{
    const auto count = tunnel.routingDirect.size() + tunnel.routingProxy.size() + tunnel.routingBlock.size();
    if (!tunnel.routingRulesActive) return !count && !tunnel.routingDirectUnderlayLuid &&
        !tunnel.routingLanAccess && !tunnel.routingNoBlocking;
    if (!tunnel.lanRoutes.empty() || !tunnel.bypassRoutes.empty() ||
        count > 2U * (MaximumWindowsWfpRoutingPrefixesPerFamily + MaximumWindowsRoutingRuleHosts) ||
        (tunnel.routingDirect.empty() != (tunnel.routingDirectUnderlayLuid == 0U)) ||
        tunnel.routingDirectUnderlayLuid == tunnel.interfaceLuid || (tunnel.endpointOnly && !tunnel.routingDirect.empty()))
        return false;
    if (std::ranges::any_of(tunnel.routingDirect, [](const auto& prefix) {
        return prefix.address.family != WireGuardAddressFamily::Ipv4 || prefix.prefixLength < 2U;
    })) return false;
    for (auto* prefixes : {&tunnel.routingDirect, &tunnel.routingProxy}) {
        if (!std::ranges::all_of(*prefixes, validRoutingPrefix)) return false;
        std::ranges::sort(*prefixes, routingPrefixLess);
        if (std::ranges::adjacent_find(*prefixes) != prefixes->end()) return false;
    }
    if (!std::ranges::all_of(tunnel.routingBlock, [](const auto& block) {
        return validRoutingPrefix(block.prefix) && (!block.fallback || block.network == RoutingRuleNetwork::Any) &&
            (block.network == RoutingRuleNetwork::Any ||
            block.network == RoutingRuleNetwork::Tcp || block.network == RoutingRuleNetwork::Udp);
    })) return false;
    const auto isIpv4 = [](const auto& prefix) { return prefix.address.family == WireGuardAddressFamily::Ipv4; };
    const auto ipv4Count = tunnel.routingDirect.size() +
        static_cast<std::size_t>(std::ranges::count_if(tunnel.routingProxy, isIpv4)) +
        static_cast<std::size_t>(std::ranges::count_if(tunnel.routingBlock, isIpv4, &WindowsRoutingRuleBlock::prefix));
    constexpr auto capacity = MaximumWindowsWfpRoutingPrefixesPerFamily + MaximumWindowsRoutingRuleHosts;
    if (ipv4Count > capacity || count - ipv4Count > capacity) return false;
    std::ranges::sort(tunnel.routingBlock, routingBlockLess);
    if (std::ranges::adjacent_find(tunnel.routingBlock, [](const auto& left, const auto& right) {
            return left.prefix == right.prefix && left.network == right.network;
        }) != tunnel.routingBlock.end()) return false;
    // The kernel's exact outer transport is an independently admitted
    // exception. A conflicting selector is a refused policy.
    const auto overlapsEndpoint = [&](const auto& prefix) {
        return routingPrefixContains(prefix, tunnel.endpoint.address);
    };
    const auto transportNetwork = tunnel.endpointTcp ? RoutingRuleNetwork::Tcp : RoutingRuleNetwork::Udp;
    return !std::ranges::any_of(tunnel.routingProxy, overlapsEndpoint) &&
        !std::ranges::any_of(tunnel.routingBlock, [&](const auto& block) {
            return !block.fallback && (block.network == RoutingRuleNetwork::Any || block.network == transportNetwork) &&
                overlapsEndpoint(block.prefix);
        });
}

void appendRoutingPermit(std::vector<WindowsWfpGuardFilter>& filters, WindowsWfpGuardFilterRole outboundRole,
    WindowsWfpGuardFilterRole responseRole, const WireGuardIpPrefix& prefix, const std::uint8_t weight,
    const std::uint64_t owner, const std::uint64_t interfaceLuid)
{
    const auto destination = addressCondition(prefix.address, prefix.prefixLength);
    filters.push_back(makeFilter(outboundRole, prefix.address.family, WindowsWfpGuardAction::Permit,
        weight, false, owner, {destination, localInterfaceCondition(interfaceLuid), interfaceCondition(interfaceLuid)},
        prefix));
    // Reauthorization of a reply uses arrival, not next-hop, identity.
    filters.push_back(makeFilter(responseRole, prefix.address.family, WindowsWfpGuardAction::Permit,
        weight, false, owner, {destination, localInterfaceCondition(interfaceLuid),
            integerCondition(WindowsWfpGuardConditionKind::ArrivalInterface, interfaceLuid),
            integerCondition(WindowsWfpGuardConditionKind::NextHopInterfaceEmpty, 0U),
            integerCondition(WindowsWfpGuardConditionKind::Flags, FWP_CONDITION_FLAG_IS_REAUTHORIZE)}, prefix));
}

void appendRoutingRuleFilters(WindowsWfpGuardDesiredState& desired, const WindowsWfpGuardTunnel& tunnel)
{
    const auto luid = tunnel.interfaceLuid;
    if (!tunnel.routingNoBlocking) {
        for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
            const bool v4 = family == WireGuardAddressFamily::Ipv4;
            const WireGuardIpPrefix all{.address = {.family = family}, .prefixLength = 0U};
            // Keep the routing guard until the exact adapter routes retire.
            desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv4
                : WindowsWfpGuardFilterRole::RoutingFallbackBlockIpv6, family,
                WindowsWfpGuardAction::Block, 0U, true, luid, {}, all));
        }
    }
    for (const auto& prefix : tunnel.routingDirect) {
        desired.filters.push_back(makeFilter(WindowsWfpGuardFilterRole::RoutingDirectDnsBlockIpv4,
            WireGuardAddressFamily::Ipv4, WindowsWfpGuardAction::Block, 9U, true, luid,
            {addressCondition(prefix.address, prefix.prefixLength),
                integerCondition(WindowsWfpGuardConditionKind::RemotePort, DnsPort)}, prefix));
        appendRoutingPermit(desired.filters, WindowsWfpGuardFilterRole::RoutingDirectIpv4,
            WindowsWfpGuardFilterRole::RoutingDirectResponseIpv4, prefix, 8U, luid, tunnel.routingDirectUnderlayLuid);
    }
    for (const auto& prefix : tunnel.routingProxy) {
        const bool v4 = prefix.address.family == WireGuardAddressFamily::Ipv4;
        // An explicit Via VPN selector cannot escape through a stale Direct
        // route, even when the ordinary global kill switch is disabled.
        desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::RoutingProxyBlockIpv4
            : WindowsWfpGuardFilterRole::RoutingProxyBlockIpv6, prefix.address.family,
            WindowsWfpGuardAction::Block, 18U, true, luid, {addressCondition(prefix.address, prefix.prefixLength)}, prefix));
        if (!tunnel.endpointOnly) appendRoutingPermit(desired.filters,
            v4 ? WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv4 : WindowsWfpGuardFilterRole::RoutingProxyTunnelIpv6,
            v4 ? WindowsWfpGuardFilterRole::RoutingProxyResponseIpv4 : WindowsWfpGuardFilterRole::RoutingProxyResponseIpv6,
            prefix, 19U, luid, luid);
    }
    for (const auto& block : tunnel.routingBlock) {
        const auto& prefix = block.prefix;
        std::vector<WindowsWfpGuardCondition> conditions{addressCondition(prefix.address, prefix.prefixLength)};
        if (block.network != RoutingRuleNetwork::Any)
            conditions.push_back(integerCondition(WindowsWfpGuardConditionKind::IpProtocol,
                block.network == RoutingRuleNetwork::Tcp ? TcpProtocol : UdpProtocol));
        const bool v4 = prefix.address.family == WireGuardAddressFamily::Ipv4;
        // Explicit blocks outrank every permit. The final fallback applies
        // above ordinary tunnel data and below DNS and verified physical LAN.
        desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::RoutingBlockIpv4
            : WindowsWfpGuardFilterRole::RoutingBlockIpv6, prefix.address.family,
            WindowsWfpGuardAction::Block, block.fallback ? 14U : 20U, true, luid, std::move(conditions), prefix));
    }
}

std::vector<WindowsWfpGuardFilter> routingFiltersRemoved(const WindowsWfpGuardTunnel& previous,
    const WindowsWfpGuardTunnel& next)
{
    WindowsWfpGuardTunnel delta;
    delta.interfaceLuid = previous.interfaceLuid;
    delta.endpointOnly = previous.endpointOnly;
    delta.routingNoBlocking = true; // Global routing fallback is unchanged.
    delta.routingDirectUnderlayLuid = previous.routingDirectUnderlayLuid;
    if (previous.routingDirectUnderlayLuid != next.routingDirectUnderlayLuid)
        delta.routingDirect = previous.routingDirect;
    else
        std::ranges::set_difference(previous.routingDirect, next.routingDirect,
            std::back_inserter(delta.routingDirect), routingPrefixLess);
    std::ranges::set_difference(previous.routingProxy, next.routingProxy,
        std::back_inserter(delta.routingProxy), routingPrefixLess);
    std::ranges::set_difference(previous.routingBlock, next.routingBlock,
        std::back_inserter(delta.routingBlock), routingBlockLess);
    WindowsWfpGuardDesiredState filters;
    appendRoutingRuleFilters(filters, delta);
    return std::move(filters.filters);
}
}

std::optional<WindowsWfpGuardDesiredState>
makeWindowsWfpGuardDesiredState(
    const std::span<const WindowsWfpGuardTunnel> tunnels,
    const std::span<const WireGuardIpPrefix> retainedLanRoutes,
    const bool globalGuardEnabled, const bool inverseMode,
    const std::span<const WireGuardIpPrefix> inversePrefixes,
    const SplitTunnelMode applicationsMode,
    const std::span<const std::vector<std::uint8_t>> applications)
{
    if (tunnels.size() > MaximumWindowsWfpGuardTunnels ||
        (!retainedLanRoutes.empty() && !isValidWindowsLanRoutes(retainedLanRoutes)) ||
        inversePrefixes.size() > MaximumWindowsInverseRoutes ||
        (!inverseMode && !inversePrefixes.empty()) ||
        (applicationsMode != SplitTunnelMode::Off && applicationsMode != SplitTunnelMode::Include &&
            applicationsMode != SplitTunnelMode::Exclude) ||
        (applicationsMode == SplitTunnelMode::Off && !applications.empty()) ||
        applications.size() > 2U * MaximumSplitTunnelExecutables ||
        (!inverseMode && applicationsMode != SplitTunnelMode::Off)) {
        return std::nullopt;
    }

    WindowsWfpGuardDesiredState desired;
    desired.inverseMode = inverseMode;
    desired.applicationsMode = applicationsMode;
    for (const auto& application : applications) {
        if (application.empty() || application.size() > 8192U ||
            std::ranges::find(desired.applications, application) != desired.applications.end()) return std::nullopt;
        desired.applications.push_back(application);
    }
    std::sort(desired.applications.begin(), desired.applications.end());
    for (const auto& prefix : inversePrefixes) {
        const auto bits = prefix.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
        if (!isCanonicalAddress(prefix.address) || !prefix.prefixLength || prefix.prefixLength > bits)
            return std::nullopt;
        for (std::size_t bit = prefix.prefixLength; bit < bits; ++bit)
            if (prefix.address.bytes[bit / 8U] & (0x80U >> (bit % 8U))) return std::nullopt;
        if (std::ranges::find(desired.inversePrefixes, prefix) == desired.inversePrefixes.end())
            desired.inversePrefixes.push_back(prefix);
    }
    std::sort(desired.inversePrefixes.begin(), desired.inversePrefixes.end(), prefixLess);
    desired.retainedLanRoutes.assign(retainedLanRoutes.begin(), retainedLanRoutes.end());
    std::sort(desired.retainedLanRoutes.begin(), desired.retainedLanRoutes.end(), prefixLess);
    desired.tunnels.reserve(tunnels.size());
    for (const WindowsWfpGuardTunnel& tunnel : tunnels) {
        if (tunnel.agentManagedEndpoint && (!tunnel.lanRoutes.empty() ||
            tunnel.endpointTcp || tunnel.viaPrimary)) return std::nullopt;
        if (tunnel.interfaceLuid == 0U ||
            tunnel.endpoint.port == 0U ||
            !isCanonicalAddress(tunnel.endpoint.address)) {
            return std::nullopt;
        }
        const bool duplicate = std::any_of(
            desired.tunnels.begin(),
            desired.tunnels.end(),
            [&tunnel](const WindowsWfpGuardTunnel& existing) {
                return existing.interfaceLuid ==
                    tunnel.interfaceLuid;
            });
        if (duplicate) {
            return std::nullopt;
        }
        auto normalized = tunnel;
        if (normalized.endpointApplicationId.empty() != (normalized.endpointUnderlayLuid == 0U) ||
            normalized.endpointApplicationId.size() > 8192U ||
            (normalized.endpointUnderlayLuid && (normalized.endpointUnderlayLuid == normalized.interfaceLuid ||
                normalized.endpointTcp || normalized.agentManagedEndpoint || !normalized.lanRoutes.empty())))
            return std::nullopt;
        if (!normalizeRoutingRules(normalized) || (inverseMode && normalized.routingRulesActive)) return std::nullopt;
        if (!normalized.bypassRoutes.empty()) {
            // Only a primary tunnel carries split-tunnel policy.
            if (!normalized.lanRoutes.empty() || normalized.endpointOnly ||
                !isValidWindowsBypassRoutes(normalized.bypassRoutes)) {
                return std::nullopt;
            }
            std::sort(normalized.bypassRoutes.begin(), normalized.bypassRoutes.end(), prefixLess);
        }
        if (!normalized.lanRoutes.empty()) {
            if (!isValidWindowsLanRoutes(normalized.lanRoutes) ||
                std::any_of(normalized.lanRoutes.begin(), normalized.lanRoutes.end(),
                    [&tunnel](const auto& prefix) {
                        return prefixContains(prefix, tunnel.endpoint.address);
                    })) {
                return std::nullopt;
            }
            std::sort(normalized.lanRoutes.begin(), normalized.lanRoutes.end(), prefixLess);
            if (desired.retainedLanRoutes.empty()) {
                desired.retainedLanRoutes = normalized.lanRoutes;
            } else if (desired.retainedLanRoutes != normalized.lanRoutes) {
                // A changed route set requires explicit release of the old policy.
                return std::nullopt;
            }
        } else if (normalized.viaPrimary || (normalized.endpointTcp && !normalized.endpointOnly &&
                normalized.endpoint.address.family != WireGuardAddressFamily::Ipv6)) {
            return std::nullopt;
        }
        desired.tunnels.push_back(std::move(normalized));
    }

    const bool routingNoBlocking = std::ranges::any_of(desired.tunnels, &WindowsWfpGuardTunnel::routingNoBlocking);
    desired.globalGuardEnabled = !routingNoBlocking && (globalGuardEnabled ||
        std::any_of(
            desired.tunnels.begin(),
            desired.tunnels.end(),
            [](const WindowsWfpGuardTunnel& tunnel) {
                return tunnel.lanRoutes.empty();
            }));

    for (const auto& lan : desired.tunnels) {
        if (lan.lanRoutes.empty()) {
            continue;
        }
        for (const auto& other : desired.tunnels) {
            if ((!other.lanRoutes.empty() && other.viaPrimary != lan.viaPrimary) ||
                (lan.viaPrimary && !lan.endpointTcp && other.lanRoutes.empty() &&
                 other.endpoint == lan.endpoint)) {
                // A direct LAN bootstrap or the primary WG UDP endpoint hole
                // must not accidentally authorize a nested LAN outer packet.
                return std::nullopt;
            }
        }
    }

    // Canonical order so that the same set of tunnels always produces the
    // same state regardless of the order they were added in. Reconciliation
    // compares whole states, and an order-dependent state would report
    // spurious differences.
    std::sort(
        desired.tunnels.begin(),
        desired.tunnels.end(),
        [](const WindowsWfpGuardTunnel& left,
           const WindowsWfpGuardTunnel& right) {
            return left.interfaceLuid < right.interfaceLuid;
        });

    desired.filters.reserve(6U + (desired.tunnels.size() * 3U));
    const bool routingRules = hasRoutingRules(desired.tunnels);
    // The LAN leg has an independent tunnel permit above the ordinary
    // fall-through block. Device rules and that live leg cannot share a
    // classifier without accidentally granting the LAN leg Proxy traffic.
    if (routingRules && std::ranges::any_of(desired.tunnels, [](const auto& tunnel) {
        return !tunnel.lanRoutes.empty();
    })) return std::nullopt;

    // Permits do not survive BFE/system restart. A service crash can leave
    // non-dynamic filters installed until recovery; their exact interface
    // condition still cannot permit fallback over another interface.
    for (const WindowsWfpGuardTunnel& tunnel : desired.tunnels) {
        const bool lan = !tunnel.lanRoutes.empty();
        if (tunnel.routingRulesActive) appendRoutingRuleFilters(desired, tunnel);
        if (lan) {
            if (!tunnel.endpointOnly) {
                for (const auto& prefix : tunnel.lanRoutes) {
                    desired.filters.push_back(makeFilter(
                        WindowsWfpGuardFilterRole::LanTunnelIpv4,
                        WireGuardAddressFamily::Ipv4,
                        WindowsWfpGuardAction::Permit, 15U, false,
                        tunnel.interfaceLuid,
                        {interfaceCondition(tunnel.interfaceLuid),
                         addressCondition(prefix.address, prefix.prefixLength)}, prefix));
                }
            }
        } else if (!tunnel.endpointOnly && (!inverseMode || applicationsMode == SplitTunnelMode::Exclude)) {
            // As the official WireGuard client: by the interface of the
            // local address. The next-hop interface used before is not what a
            // connection redirected to a local proxy (an antivirus web filter)
            // reports, and such flows were refused here while the same flows
            // passed the official client's guard. Role, key and tag are those
            // of 0.3.43, which reads this filter as its own and rewrites it.
            desired.filters.push_back(makeFilter(
                WindowsWfpGuardFilterRole::TunnelIpv4,
                WireGuardAddressFamily::Ipv4,
                WindowsWfpGuardAction::Permit,
                13U,
                false,
                tunnel.interfaceLuid,
                {localInterfaceCondition(tunnel.interfaceLuid)}));
            desired.filters.push_back(makeFilter(
                WindowsWfpGuardFilterRole::TunnelIpv6,
                WireGuardAddressFamily::Ipv6,
                WindowsWfpGuardAction::Permit,
                13U,
                false,
                tunnel.interfaceLuid,
                {localInterfaceCondition(tunnel.interfaceLuid)}));
            // Split tunnel (exclude): below the tunnel permit and above the
            // global block - DNS to a bypassed prefix stays blocked (9), any
            // other traffic to it may leave over the physical network (8).
            for (const auto& prefix : tunnel.bypassRoutes) {
                desired.filters.push_back(makeFilter(
                    WindowsWfpGuardFilterRole::BypassDnsBlockIpv4,
                    WireGuardAddressFamily::Ipv4, WindowsWfpGuardAction::Block, 9U, false,
                    tunnel.interfaceLuid,
                    {addressCondition(prefix.address, prefix.prefixLength),
                     integerCondition(WindowsWfpGuardConditionKind::RemotePort, DnsPort)}, prefix));
                desired.filters.push_back(makeFilter(
                    WindowsWfpGuardFilterRole::BypassPermitIpv4,
                    WireGuardAddressFamily::Ipv4, WindowsWfpGuardAction::Permit, 8U, false,
                    tunnel.interfaceLuid,
                    {addressCondition(prefix.address, prefix.prefixLength)}, prefix));
            }
        }

        if ((lan && tunnel.viaPrimary) || tunnel.agentManagedEndpoint) {
            // Primary tunnel permits already carry OpenVPN's encrypted outer
            // connection. A separate address/port exemption would let it escape
            // over the physical interface on primary loss, even with source bind.
            // Bootstrap deliberately contributes CIDR blocks only; its durable
            // network journal gates release until owned-process cleanup completes.
            continue;
        }

        const WireGuardAddressFamily endpointFamily =
            tunnel.endpoint.address.family;
        const std::uint8_t endpointPrefixLength =
            endpointFamily == WireGuardAddressFamily::Ipv4
            ? 32U
            : 128U;
        // Inverse mode has no global block for this permit to outrank, and
        // its selected-destination blocks (12) must win over a generic
        // address/port hole: a LAN server inside a selected prefix stays
        // blocked instead of letting any application reach it directly.
        auto endpointFilter = makeFilter(
            endpointFamily == WireGuardAddressFamily::Ipv4
                ? (lan ? WindowsWfpGuardFilterRole::LanEndpointIpv4
                       : WindowsWfpGuardFilterRole::EndpointIpv4)
                : (lan ? WindowsWfpGuardFilterRole::LanEndpointIpv6
                       : WindowsWfpGuardFilterRole::EndpointIpv6),
            endpointFamily,
            WindowsWfpGuardAction::Permit,
            inverseMode ? 11U : routingRules ? 19U : 12U,
            false,
            tunnel.interfaceLuid,
            {
                addressCondition(
                    tunnel.endpoint.address,
                    endpointPrefixLength),
                integerCondition(
                    WindowsWfpGuardConditionKind::IpProtocol,
                    tunnel.endpointTcp ? 6U : UdpProtocol),
                integerCondition(
                    WindowsWfpGuardConditionKind::RemotePort,
                    tunnel.endpoint.port),
            });
        if (tunnel.endpointUnderlayLuid) {
            endpointFilter.conditions.push_back(localInterfaceCondition(tunnel.endpointUnderlayLuid));
            endpointFilter.conditions.push_back({.kind = WindowsWfpGuardConditionKind::ApplicationId,
                .applicationId = tunnel.endpointApplicationId});
        }
        desired.filters.push_back(std::move(endpointFilter));
    }

    // Same-sublayer arbitration: LAN permit(15) > LAN CIDR block(14) >
    // main VPN permit(13). Therefore WG cannot become a fallback for LAN.
    for (const auto& prefix : desired.retainedLanRoutes) {
        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::LanBlockIpv4,
            WireGuardAddressFamily::Ipv4, WindowsWfpGuardAction::Block,
            14U, true, 0U,
            {addressCondition(prefix.address, prefix.prefixLength)}, prefix));
    }

    if (inverseMode) {
        desired.globalGuardEnabled = false;
        // Selective primary permits (13) remain below LAN isolation (14).
        // Their blocks (12) still outrank the engine's direct lease (11).
        for (const auto& prefix : desired.inversePrefixes) {
            const bool v4 = prefix.address.family == WireGuardAddressFamily::Ipv4;
            desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::InverseBlockIpv4
                : WindowsWfpGuardFilterRole::InverseBlockIpv6, prefix.address.family,
                WindowsWfpGuardAction::Block, 12U, true, 0U,
                {addressCondition(prefix.address, prefix.prefixLength)}, prefix));
            for (const auto& tunnel : desired.tunnels) {
                if (tunnel.endpointOnly || !tunnel.lanRoutes.empty()) continue;
                desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::InverseTunnelIpv4
                    : WindowsWfpGuardFilterRole::InverseTunnelIpv6, prefix.address.family,
                    WindowsWfpGuardAction::Permit, 13U, false, tunnel.interfaceLuid,
                    {localInterfaceCondition(tunnel.interfaceLuid), interfaceCondition(tunnel.interfaceLuid),
                     addressCondition(prefix.address, prefix.prefixLength)}, prefix));
            }
        }
    }
    if (applicationsMode != SplitTunnelMode::Off) {
        for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
            const bool v4 = family == WireGuardAddressFamily::Ipv4;
            // Local IPC and DHCP are infrastructure, independent of whether
            // the selected application is allowed to reach the Internet.
            desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::ApplicationLoopbackIpv4
                : WindowsWfpGuardFilterRole::ApplicationLoopbackIpv6, family,
                WindowsWfpGuardAction::Permit, 15U, true, 0U, {loopbackCondition()}));
            desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::ApplicationDhcpIpv4
                : WindowsWfpGuardFilterRole::ApplicationDhcpIpv6, family,
                WindowsWfpGuardAction::Permit, 15U, true, 0U,
                {integerCondition(WindowsWfpGuardConditionKind::IpProtocol, UdpProtocol),
                 integerCondition(WindowsWfpGuardConditionKind::LocalPort,
                    v4 ? DhcpV4ClientPort : DhcpV6ClientPort),
                 integerCondition(WindowsWfpGuardConditionKind::RemotePort,
                    v4 ? DhcpV4ServerPort : DhcpV6ServerPort)}));
            if (applicationsMode == SplitTunnelMode::Exclude)
                desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::ApplicationComplementBlockIpv4
                    : WindowsWfpGuardFilterRole::ApplicationComplementBlockIpv6, family,
                    WindowsWfpGuardAction::Block, 7U, true, 0U, {}));
            for (const auto& application : desired.applications) {
                const auto app = WindowsWfpGuardCondition{.kind = WindowsWfpGuardConditionKind::ApplicationId,
                    .applicationId = application};
                desired.filters.push_back(makeFilter(applicationsMode == SplitTunnelMode::Include
                    ? (v4 ? WindowsWfpGuardFilterRole::ApplicationBlockIpv4 : WindowsWfpGuardFilterRole::ApplicationBlockIpv6)
                    : (v4 ? WindowsWfpGuardFilterRole::ApplicationBypassIpv4 : WindowsWfpGuardFilterRole::ApplicationBypassIpv6),
                    family, applicationsMode == SplitTunnelMode::Include
                        ? WindowsWfpGuardAction::Block : WindowsWfpGuardAction::Permit,
                    applicationsMode == SplitTunnelMode::Include ? 12U : 8U, true, 0U, {app}));
                if (applicationsMode != SplitTunnelMode::Include) continue;
                for (const auto& tunnel : desired.tunnels) {
                    if (tunnel.endpointOnly || !tunnel.lanRoutes.empty()) continue;
                    desired.filters.push_back(makeFilter(v4 ? WindowsWfpGuardFilterRole::ApplicationTunnelIpv4
                        : WindowsWfpGuardFilterRole::ApplicationTunnelIpv6, family,
                        WindowsWfpGuardAction::Permit, 13U, false, tunnel.interfaceLuid,
                        {localInterfaceCondition(tunnel.interfaceLuid), interfaceCondition(tunnel.interfaceLuid), app}));
                }
            }
        }
    }
    if (desired.globalGuardEnabled && !inverseMode) {
        // Global policy: installed once, never removed when a tunnel goes away.
        // This canonical representation retains the legacy durable flags.
        // The native Normal session projects ALL filters to dynamic lifetime;
        // only explicit Strict/legacy protection persists beyond agent death.
        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::LoopbackIpv4,
            WireGuardAddressFamily::Ipv4,
            WindowsWfpGuardAction::Permit,
            11U,
            true,
            0U,
            {loopbackCondition()}));
        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::LoopbackIpv6,
            WireGuardAddressFamily::Ipv6,
            WindowsWfpGuardAction::Permit,
            11U,
            true,
            0U,
            {loopbackCondition()}));

        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::DhcpIpv4,
            WireGuardAddressFamily::Ipv4,
            WindowsWfpGuardAction::Permit,
            10U,
            true,
            0U,
            {
                integerCondition(
                    WindowsWfpGuardConditionKind::IpProtocol,
                    UdpProtocol),
                integerCondition(
                    WindowsWfpGuardConditionKind::LocalPort,
                    DhcpV4ClientPort),
                integerCondition(
                    WindowsWfpGuardConditionKind::RemotePort,
                    DhcpV4ServerPort),
            }));
        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::DhcpIpv6,
            WireGuardAddressFamily::Ipv6,
            WindowsWfpGuardAction::Permit,
            10U,
            true,
            0U,
            {
                integerCondition(
                    WindowsWfpGuardConditionKind::IpProtocol,
                    UdpProtocol),
                integerCondition(
                    WindowsWfpGuardConditionKind::LocalPort,
                    DhcpV6ClientPort),
                integerCondition(
                    WindowsWfpGuardConditionKind::RemotePort,
                    DhcpV6ServerPort),
            }));

        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::BlockIpv4,
            WireGuardAddressFamily::Ipv4,
            WindowsWfpGuardAction::Block,
            0U,
            true,
            0U,
            {}));
        desired.filters.push_back(makeFilter(
            WindowsWfpGuardFilterRole::BlockIpv6,
            WireGuardAddressFamily::Ipv6,
            WindowsWfpGuardAction::Block,
            0U,
            true,
            0U,
            {}));
    }
    return desired;
}

WindowsWfpProtectionObservation observeWindowsWfpProtectionTransaction(
    IWindowsWfpReconciliationTransaction& transaction) noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpTransactionReadback);
    const auto unknown = [](const std::uint32_t step) noexcept {
        (void)awgNativeFailure(step);
        return WindowsWfpProtectionObservation::Unknown;
    };
    try {
        if (!transaction.begin()) return unknown(2500U);
        const auto status = transaction.providerStatus();
        if (status != WindowsWfpGuardProviderStatus::Absent &&
            status != WindowsWfpGuardProviderStatus::ActiveOwned) return unknown(2501U);
        if (!transaction.subLayerIsOwned()) return unknown(2502U);
        std::vector<WindowsWfpGuardFilterIdentity> installed;
        bool recognised = false;
        if (!transaction.collectOwnedFilters(installed, recognised)) return unknown(2503U);
        if (!recognised) return unknown(2504U);
        const auto retained = transaction.readLanRoutes(installed, false);
        const auto global = transaction.readGlobalGuardEnabled(installed);
        if (!retained) return unknown(2505U);
        if (!global) return unknown(2506U);
        if (status == WindowsWfpGuardProviderStatus::Absent) {
            return installed.empty() && retained->empty() && !*global
                ? WindowsWfpProtectionObservation::Absent : unknown(2507U);
        }
        if (*global) {
            const auto required = makeWindowsWfpGuardDesiredState({}, *retained, true);
            if (!required) return unknown(2508U);
            for (const auto& filter : required->filters) {
                if (!transaction.filterMatches(filter, {}))
                    return unknown(2509U);
            }
            return WindowsWfpProtectionObservation::Protected;
        }
        return WindowsWfpProtectionObservation::OwnedOpen;
    } catch (...) { return unknown(2510U); }
}

WindowsWfpProtectionObservation WindowsSystemWfpNativeApi::observeProtectionPolicy() noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpNativeObservation);
    diagnostics::DiagnosticSpan waitSpan(diagnostics::SpanPhase::WfpLockWait);
    const std::lock_guard lock(state_->mutex);
    const State::LeaseOwner owner(*state_, 3U);
    waitSpan.finish();
    diagnostics::DiagnosticSpan holdSpan(diagnostics::SpanPhase::WfpLockHold);
    State::ObservationProof proof(*state_);
    if (state_->retainedLifetimeTransition) return WindowsWfpProtectionObservation::Unknown;
    if (proof.mayReuse()) {
        if (const auto recent = state_->observationReuse.policy(proof.epoch, proof.started)) {
            proof.proved = true;
            return *recent;
        }
    }
    try {
        // Direct-LAN withdrawal is best effort here and does not determine
        // this method's guard result. Its errors cannot mask mandatory proof.
        { diagnostics::DiagnosticSpan inventorySpan(diagnostics::SpanPhase::WfpInventory);
          const AwgOptionalDiagnosticProbe optionalProbe; (void)state_->refreshDirectLan(); }
        diagnostics::DiagnosticSpan coexistenceSpan(diagnostics::SpanPhase::WfpInventory);
        if (!state_->refreshAndProjectCoexistence()) {
            if (windowsWfpCoexistenceFailureRequiresOpen(state_->coexistenceError))
                state_->releaseBlocksAfterCoexistenceFailure();
            return WindowsWfpProtectionObservation::Unknown;
        }
    } catch (...) { return WindowsWfpProtectionObservation::Unknown; }
    WindowsWfpReconciliationTransaction transaction(nullptr, false, true);
    const auto observed = transaction.open() ? observeWindowsWfpProtectionTransaction(transaction)
                                             : WindowsWfpProtectionObservation::Unknown;
    if (observed == WindowsWfpProtectionObservation::Protected || observed == WindowsWfpProtectionObservation::OwnedOpen) {
        proof.proved = true;
        if (proof.reusable) state_->observationReuse.rememberPolicy(observed, proof.epoch, proof.started);
    }
    return observed;
}

bool WindowsSystemWfpNativeApi::reconcileTunnelDnsProtection(
    const std::span<const WindowsWfpGuardTunnel> tunnels) noexcept
{
    try {
        const auto filters = makeWindowsWfpTunnelDnsProtection(tunnels);
        if (!filters) return false;
        if (filters->empty() && !setLanDns(std::nullopt)) return false;
        const std::lock_guard lock(state_->tunnelDnsMutex);
        if (!filters->empty() && state_->blockingInterrupted.load(std::memory_order_acquire)) return false;
        const bool ok = state_->tunnelDns.replace(
            state_->withDnsExceptions(*filters, state_->standbyProbes, state_->tunnelDnsLanPermits), {});
        if (ok && !filters->empty() && state_->blockingInterrupted.load(std::memory_order_acquire)) {
            (void)state_->tunnelDns.close();
            return false;
        }
        if (ok) state_->tunnelDnsBase = *filters;
        if (ok) diagnostics::record(diagnostics::Event::AgentCommandResult, {
            {diagnostics::Field::Operation, 126U}, {diagnostics::Field::NativeSubstep, 1U},
            {diagnostics::Field::Count, filters->size()}, {diagnostics::Field::Success, 1U}});
        return ok;
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::observeTunnelDnsProtection(
    const std::span<const WindowsWfpGuardTunnel> tunnels) noexcept
{
    try {
        const auto filters = makeWindowsWfpTunnelDnsProtection(tunnels);
        if (!filters) return false;
        const std::lock_guard lock(state_->tunnelDnsMutex);
        return state_->withDnsExceptions(*filters, state_->standbyProbes, state_->tunnelDnsLanPermits) ==
            state_->tunnelDns.filters() &&
            state_->tunnelDns.observe();
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::reconcileTunnelIpv6Protection(
    const std::span<const WindowsWfpGuardTunnel> tunnels,
    const std::span<const std::uint64_t> limitedPayloads) noexcept
{
    try {
        auto filters = makeWindowsWfpTunnelIpv6Protection(tunnels, limitedPayloads);
        if (!filters) return false;
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        if (filters->empty()) return state_->tunnelIpv6.close();
        if (state_->blockingInterrupted.load(std::memory_order_acquire)) return false;
        {
            // Managed AWG endpoint authority is the pinned helper tuple, not
            // the looser socket tuple used for in-kernel WireGuard transport.
            const std::lock_guard registrationLock(managedAwgRegistrationMutex);
            for (const auto& registration : managedAwgRegistrations) {
                if (registration->filter.family == WireGuardAddressFamily::Ipv6 &&
                    std::ranges::any_of(tunnels, [&](const auto& tunnel) {
                        return tunnel.agentManagedEndpoint && tunnel.endpoint == registration->endpoint;
                    })) filters->push_back(registration->filter);
            }
        }
        {
            const std::lock_guard registrationLock(coexistenceRegistrationMutex);
            for (const auto& registration : coexistenceRegistrations) {
                const auto& permit = registration->filter;
                if (!registration->xrayEndpoint || permit.family != WireGuardAddressFamily::Ipv6 ||
                    permit.action != WindowsWfpGuardAction::Permit) continue;
                if (std::ranges::any_of(tunnels, [&](const auto& tunnel) {
                        if (!tunnel.agentManagedEndpoint) return false;
                        const WireGuardIpPrefix remote{tunnel.endpoint.address, 128U};
                        return std::ranges::any_of(permit.conditions, [&](const auto& condition) {
                            return condition.addressPrefix == remote;
                        }) && std::ranges::any_of(permit.conditions, [&](const auto& condition) {
                            return condition.kind == WindowsWfpGuardConditionKind::RemotePort &&
                                condition.integerValue == tunnel.endpoint.port;
                        });
                    })) filters->push_back(permit);
            }
        }
        if (!state_->tunnelIpv6.replace(*filters, {})) return false;
        if (!state_->blockingInterrupted.load(std::memory_order_acquire)) return state_->tunnelIpv6.observe();
        (void)state_->tunnelIpv6.close();
        return false;
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::observeTunnelIpv6Protection() noexcept
{
    const std::lock_guard lock(state_->mutex);
    const State::LeaseOwner owner(*state_, 3U);
    return state_->tunnelIpv6.observe();
}

bool WindowsSystemWfpNativeApi::setLanDns(const std::optional<WindowsLanDnsBinding>& binding) noexcept
{
    try {
        if (state_->isolatedProof) return !binding;
        std::optional<State::LanDnsAuthorization> authorization;
        std::vector<WindowsWfpGuardFilter> filters;
        if (binding) {
            auto dnsClient = readWindowsApplicationDnsServiceIdentity();
            if (dnsClient) {
                std::vector<WindowsWfpLanDnsCaller> callers{{std::move(dnsClient->serviceHostApplicationId),
                    std::move(dnsClient->dnsCacheUserSecurityDescriptor)}};
                if (binding->useRulesResolver) {
                    // Loopback rules DNS forwards LAN namespaces from the
                    // agent's raw socket. Dnscache handles NRPT fallback.
                    auto appId = currentApplicationId();
                    if (appId) callers.push_back({std::move(*appId), localSystemWfpMatchDescriptor()});
                }
                if (auto permits = makeWindowsWfpLanDnsPermits(*binding, callers)) {
                    authorization.emplace(*binding, std::move(callers));
                    filters = std::move(*permits);
                }
            }
        }
        const std::lock_guard stateLock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        const std::lock_guard dnsLock(state_->tunnelDnsMutex);
        if (binding && (state_->tunnelDnsBase.empty() ||
                state_->blockingInterrupted.load(std::memory_order_acquire))) return false;
        const bool authorized = authorization.has_value();
        if (!authorized && !state_->lanDnsBinding && state_->tunnelDnsLanPermits.empty()) return !binding;
        auto previous = std::exchange(state_->lanDnsBinding, std::move(authorization));
        // The base LAN DNS block and the connected DNS block are in distinct
        // owned sublayers. Both must admit the exact tuple before publishing
        // the namespace. On a failed update, withdraw the new exception.
        const bool refreshed = state_->refreshDirectLan() || (!authorized && state_->directLan.close());
        const bool local = refreshed && std::ranges::all_of(filters, [&](const auto& filter) {
            const auto& installed = state_->directLan.filters();
            return std::ranges::find(installed, filter) != installed.end();
        });
        const auto next = local ? std::span<const WindowsWfpGuardFilter>{filters}
                                : std::span<const WindowsWfpGuardFilter>{};
        const bool connected = state_->tunnelDns.replace(
            state_->withDnsExceptions(state_->tunnelDnsBase, state_->standbyProbes,
                next), {});
        if (connected) state_->tunnelDnsLanPermits.assign(next.begin(), next.end());
        if (connected && local && (!authorized || !state_->blockingInterrupted.load(std::memory_order_acquire)))
            return !binding || authorized;
        auto failed = std::exchange(state_->lanDnsBinding, std::nullopt);
        if (!state_->refreshDirectLan() && !state_->directLan.close())
            state_->lanDnsBinding = previous ? std::move(previous) : std::move(failed);
        if (state_->tunnelDns.replace(state_->withDnsExceptions(state_->tunnelDnsBase, state_->standbyProbes, {}), {}))
            state_->tunnelDnsLanPermits.clear();
        return false;
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::supportsStandbyProbeGuard() const noexcept
{
    return !state_->isolatedProof;
}

bool WindowsSystemWfpNativeApi::installStandbyProbeGuard(const std::uint64_t interfaceLuid,
    const std::span<const WireGuardIpAddress> dnsServers) noexcept
{
    try {
        if (!interfaceLuid || dnsServers.empty() || dnsServers.size() > MaximumWireGuardDnsServers ||
            state_->isolatedProof) return false;
        const auto application = currentApplicationId();
        if (!application) return false;
        const auto identity = localSystemWfpMatchDescriptor();
        if (identity.empty()) return false;
        auto filters = makeStandbyProbeFilters(interfaceLuid, dnsServers, *application, identity);
        const std::lock_guard lock(state_->tunnelDnsMutex);
        auto& probes = state_->standbyProbes;
        if (state_->blockingInterrupted.load(std::memory_order_acquire) || probes.size() >= MaximumWindowsWfpGuardTunnels ||
            std::ranges::find(probes, interfaceLuid, &StandbyProbeFilters::interfaceLuid) != probes.end()) return false;
        probes.push_back(std::move(filters));
        return state_->applyStandbyProbeFilters(probes, true) &&
            !state_->blockingInterrupted.load(std::memory_order_acquire);
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::observeStandbyProbeGuard(const std::uint64_t interfaceLuid) noexcept
{
    try {
        const std::lock_guard lock(state_->tunnelDnsMutex);
        const auto& probes = state_->standbyProbes;
        return std::ranges::find(probes, interfaceLuid, &StandbyProbeFilters::interfaceLuid) != probes.end() &&
            !state_->standbyProbeIsolation.filters().empty() && !state_->standbyProbePermits.filters().empty() &&
            state_->standbyProbeIsolation.observe() && state_->standbyProbePermits.observe();
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::removeStandbyProbeGuard(const std::uint64_t interfaceLuid) noexcept
{
    try {
        const std::lock_guard lock(state_->tunnelDnsMutex);
        auto& probes = state_->standbyProbes;
        if (std::ranges::find(probes, interfaceLuid, &StandbyProbeFilters::interfaceLuid) == probes.end()) return true;
        auto retained = probes;
        std::erase_if(retained, [interfaceLuid](const auto& probe) { return probe.interfaceLuid == interfaceLuid; });
        if (!state_->applyStandbyProbeFilters(retained, false)) return false;
        probes = std::move(retained);
        return true;
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::reconcileAtomically(
    const WindowsWfpGuardDesiredState& requested,
    const bool createIfAbsent) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        return reconcileReported(*state_, 2U, [&] {
            return state_->reconcile(requested, createIfAbsent, state_->requestedPersistent);
        });
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::updateRoutingRulesAtomically(WindowsWfpGuardTunnel next) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        if (state_->blockingInterrupted.load(std::memory_order_acquire) || !state_->lastDesired ||
            state_->coexistenceProjection != State::CoexistenceProjection::Published) return false;
        auto& tunnels = state_->lastDesired->tunnels;
        const auto previous = std::ranges::find(tunnels, next.interfaceLuid, &WindowsWfpGuardTunnel::interfaceLuid);
        if (previous == tunnels.end() || !previous->routingRulesActive || !next.routingRulesActive ||
            previous->endpoint != next.endpoint ||
            previous->routingNoBlocking != next.routingNoBlocking ||
            previous->routingLanAccess != next.routingLanAccess || previous->endpointOnly != next.endpointOnly ||
            (!state_->persistent && !state_->dynamicEngine.get())) return false;
        const auto removed = routingFiltersRemoved(*previous, next);
        const auto added = routingFiltersRemoved(next, *previous);
        if (removed.empty() && added.empty()) {
            *previous = std::move(next);
            return true;
        }

        WindowsWfpReconciliationTransaction transaction(state_->persistent ? nullptr : state_->dynamicEngine.get(),
            !state_->persistent, false, &state_->blockingInterrupted);
        if (!transaction.open() || !transaction.begin() ||
            transaction.providerStatus() != WindowsWfpGuardProviderStatus::ActiveOwned || !transaction.subLayerIsOwned())
            return false;
        for (const auto& filter : removed) {
            if (!transaction.filterMatches(filter, previous->endpoint) ||
                !transaction.deleteFilter(windowsWfpGuardFilterIdentity(filter))) return false;
        }
        for (const auto& filter : added) {
            if (!transaction.addFilter(filter, next.endpoint) ||
                !transaction.filterMatches(filter, next.endpoint)) return false;
        }
        if (transaction.blockingInterrupted() || !transaction.commit()) return false;
        if (transaction.blockingInterrupted()) {
            (void)transaction.removeInterruptedBlocks();
            return false;
        }
        *previous = std::move(next);
        state_->routingFiltersDirty = true;
        return true;
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::observeExactly(
    const WindowsWfpGuardDesiredState& requested) noexcept
{
    return observeExactlyState(requested) == WindowsWfpPolicyObservation::Matches;
}

WindowsWfpPolicyObservation WindowsSystemWfpNativeApi::observeExactlyState(
    const WindowsWfpGuardDesiredState& requested) noexcept
{
    using Observation = WindowsWfpPolicyObservation;
    try {
        diagnostics::DiagnosticSpan waitSpan(diagnostics::SpanPhase::WfpLockWait);
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 4U);
        waitSpan.finish();
        diagnostics::DiagnosticSpan holdSpan(diagnostics::SpanPhase::WfpLockHold);
        State::ObservationProof proof(*state_);
        if (state_->retainedLifetimeTransition) { (void)awgNativeFailure(2300U); return Observation::Unavailable; }
        if (proof.mayReuse() && state_->observationReuse.matches(requested, proof.epoch, proof.started)) {
            proof.proved = true;
            return Observation::Matches;
        }
        if (!state_->refreshAndProjectCoexistence()) {
            if (windowsWfpCoexistenceFailureRequiresOpen(state_->coexistenceError))
                state_->releaseBlocksAfterCoexistenceFailure();
            (void)awgNativeFailure(2301U);
            // A missing projection invalidates any cached exact health
            // proof, even if the new inventory or rearm is unavailable.
            if (state_->coexistenceProjection != State::CoexistenceProjection::Published)
                return Observation::Mismatch;
            return state_->coexistenceError == WindowsForeignVpnInventoryError::None ||
                state_->coexistenceError == WindowsForeignVpnInventoryError::Unavailable ||
                state_->coexistenceError == WindowsForeignVpnInventoryError::OwnedIdentityUnavailable
                ? Observation::Unavailable : Observation::Mismatch;
        }
        if (!isCanonicalDesiredState(requested)) {
            (void)awgNativeFailure(2302U);
            return Observation::Mismatch;
        }
        if (state_->isolatedCoexistence) return Observation::Unavailable;

        EngineHandle engine;
        if (!engine.open()) return Observation::Unavailable;
        const auto provider = providerStatus(engine.get());
        if (provider == WindowsWfpGuardProviderStatus::Error) return Observation::Unavailable;
        if (provider != WindowsWfpGuardProviderStatus::ActiveOwned) { (void)awgNativeFailure(2020U); return Observation::Mismatch; }
        FwpmOwnedMemory<FWPM_SUBLAYER0> subLayer;
        const DWORD subLayerResult = FwpmSubLayerGetByKey0(engine.get(), &GuardSubLayerKey, subLayer.output());
        if (subLayerResult != ERROR_SUCCESS) {
            (void)awgNativeFailure(2012U, subLayerResult);
            return subLayerResult == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) ? Observation::Mismatch : Observation::Unavailable;
        }
        if (!subLayer.get() || subLayer.get()->flags != FWPM_SUBLAYER_FLAG_PERSISTENT ||
            !subLayer.get()->providerKey || !sameGuid(*subLayer.get()->providerKey, GuardProviderKey) ||
            !sameBlob(subLayer.get()->providerData, SubLayerMarker))
            { (void)awgNativeFailure(2021U); return Observation::Mismatch; }

        Transaction transaction(engine.get());
        if (!transaction.begin()) {
            return Observation::Unavailable;
        }

        std::vector<GUID> installed, retainedLanKeys;
        bool recognised = true;
        bool retainedGlobal = false, missingBlockTag = false;
        const auto inspectScope = [&](const FWPM_FILTER0& entry) {
            if (!hasOwnedTag(entry.providerData)) {
                missingBlockTag |= entry.action.type != FWP_ACTION_PERMIT;
                return;
            }
            const auto role = static_cast<WindowsWfpGuardFilterRole>(entry.providerData.data[5]);
            if (role == WindowsWfpGuardFilterRole::LanBlockIpv4) retainedLanKeys.push_back(entry.filterKey);
            retainedGlobal |= windowsWfpGuardRoleScope(role) == WindowsWfpGuardFilterScope::Global;
        };
        if (!collectOwnedFilters(engine.get(), installed, recognised, inspectScope)) return Observation::Unavailable;
        if (!recognised) { (void)awgNativeFailure(2303U); return Observation::Mismatch; }
        if (missingBlockTag) { (void)awgNativeFailure(2304U); return Observation::Unavailable; }
        const auto retained = readLanRoutes(engine.get(), retainedLanKeys);
        if (!retained) {
            (void)awgNativeFailure(2304U);
            return Observation::Unavailable;
        }
        const auto merged = mergeRetainedPolicy(requested, *retained, retainedGlobal);
        if (!merged || installed.size() != merged->filters.size()) {
            (void)awgNativeFailure(2306U);
            return Observation::Mismatch;
        }
        const auto& desired = *merged;

        // Validate the same keys, payloads and flags directly from paged
        // enumeration. At the sparse rule limit an individual read per
        // filter would turn one health observation into tens of thousands
        // of native calls after the transaction.
        std::map<WindowsWfpGuardFilterIdentity, const WindowsWfpGuardFilter*> expectedByKey;
        for (const auto& filter : desired.filters) {
            if (!expectedByKey.emplace(windowsWfpGuardFilterIdentity(filter), &filter).second)
                return Observation::Mismatch;
        }
        bool mismatch = false;
        const auto compare = [&](const FWPM_FILTER0& actual) {
            const auto found = expectedByKey.find(filterIdentity(actual.filterKey));
            if (found == expectedByKey.end()) {
                mismatch = true;
                return;
            }
            const auto& filter = *found->second;
            const auto projected = windowsWfpGuardFilterForLifetime(filter, state_->persistent);
            OwnedFwpmFilter expected(projected, filterTagEndpoint(desired, filter));
            mismatch |= !sameFilter(actual, expected.get());
            expectedByKey.erase(found);
        };
        if (!collectOwnedFilters(engine.get(), installed, recognised, compare)) return Observation::Unavailable;
        if (!recognised || mismatch || !expectedByKey.empty()) {
            (void)awgNativeFailure(2019U);
            return Observation::Mismatch;
        }
        proof.proved = true;
        if (proof.reusable) state_->observationReuse.rememberMatch(requested, proof.epoch, proof.started);
        return Observation::Matches;
    } catch (...) {
        (void)awgNativeFailure(2307U);
        return Observation::Unavailable;
    }
}

bool WindowsSystemWfpNativeApi::disableGlobally() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        state_->forgetSuspendedCoexistencePolicy();
        state_->retainedLifetimeTransition.reset();
        state_->directLanEndpoint.reset();
        if (!state_->directLan.close()) return false;
        if (state_->dynamicEngine.get() != nullptr) {
            {
                Transaction transaction(state_->dynamicEngine.get());
                if (!transaction.begin() ||
                    !providerIsOwned(state_->dynamicEngine.get()) ||
                    !subLayerIsOwned(state_->dynamicEngine.get()) ||
                    !deleteGlobalObjects(state_->dynamicEngine.get(), false) ||
                    !transaction.commit()) return false;
            }
            if (!state_->dynamicEngine.close()) return false;
        }
        EngineHandle engine;
        if (!engine.open()) {
            return false;
        }

        Transaction transaction(engine.get());
        if (!transaction.begin() ||
            !providerIsOwned(engine.get()) ||
            !subLayerIsOwned(engine.get()) ||
            !deleteGlobalObjects(engine.get(), false)) {
            return false;
        }
        if (!transaction.commit()) return false;
        if (!state_->closeCoexistence()) return false;
        Transaction metadata(engine.get());
        if (!metadata.begin() || !deleteGlobalObjects(engine.get()) || !metadata.commit()) return false;
        state_->forgetProjection();
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsSystemWfpNativeApi::removeOwnedPolicy() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        state_->forgetSuspendedCoexistencePolicy();
        state_->retainedLifetimeTransition.reset();
        if (!state_->tunnelIpv6.close()) return false;
        state_->directLanEndpoint.reset();
        if (!state_->directLan.close()) return false;
        if (!state_->closeCoexistence()) return false;
        if (state_->dynamicEngine.get() != nullptr) {
            SecurityDescriptor security;
            if (security.create()) (void)eraseFiltersAndPrepareMetadata(
                state_->dynamicEngine.get(), false, security.get());
            // Closing this handle can remove only objects created by THIS
            // process/session, even if another provider collided meanwhile.
            const bool closed = state_->dynamicEngine.close();
            if (!closed) return false;
        }
        WindowsOwnedPolicyRemovalTransaction transaction;
        const bool ok = removeWindowsWfpOwnedPolicyTransaction(transaction);
        if (ok) state_->forgetProjection();
        return ok;
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::removeOwnedBlocks() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        state_->forgetSuspendedCoexistencePolicy();
        state_->retainedLifetimeTransition.reset();
        if (!state_->tunnelIpv6.close()) return false;
        state_->directLanEndpoint.reset();
        if (!state_->directLan.close()) return false;
        // Closing our dynamic BFE session cannot affect a tunnel or another
        // provider. The independent managed-AWG endpoint PERMIT stays alive.
        if (!state_->dynamicEngine.close()) return false;
        EngineHandle engine;
        if (!engine.open()) return false;
        Transaction transaction(engine.get());
        if (!transaction.begin() || !providerIsOwned(engine.get()) ||
            !subLayerIsOwned(engine.get())) return false;
        std::vector<GUID> blocks;
        const auto livePermits = state_->livePermitKeys(engine.get());
        if (!collectExactlyOwnedBlocks(engine.get(), blocks, true, true, livePermits) ||
            !deleteFilters(engine.get(), blocks) || !transaction.commit()) return false;
        state_->forgetProjection();
        state_->persistent = false;
        state_->requestedPersistent = false;
        state_->protectionRequested = false;
        if (!state_->closeCoexistence()) return false;
        removeUnusedOpenMetadata(engine.get());
        return collectExactlyOwnedBlocks(engine.get(), blocks, true) && blocks.empty();
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::removeOwnedGlobalBlocks() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        state_->forgetSuspendedCoexistencePolicy();
        state_->retainedLifetimeTransition.reset();
        state_->directLanEndpoint.reset();
        const bool keepSessionSelectors = state_->lastDesired && state_->lastDesired->inverseMode;
        if (!state_->directLan.close() || (!keepSessionSelectors && !state_->dynamicEngine.close())) return false;
        EngineHandle engine;
        if (!engine.open()) return false;
        Transaction transaction(engine.get());
        if (!transaction.begin()) return false;
        std::vector<GUID> blocks;
        const auto livePermits = state_->livePermitKeys(engine.get());
        // Mutation and proof have the same global-only scope. Durable selected
        // BLOCKs survive even when their policy journal temporarily refuses.
        if (!collectExactlyOwnedBlocks(engine.get(), blocks, false, true, livePermits) ||
            !deleteFilters(engine.get(), blocks) || !transaction.commit()) return false;
        if (!keepSessionSelectors) {
            state_->forgetProjection();
            state_->persistent = false;
            state_->requestedPersistent = false;
            state_->protectionRequested = false;
            if (!state_->closeCoexistence()) return false;
        }
        removeUnusedOpenMetadata(engine.get());
        return collectExactlyOwnedBlocks(engine.get(), blocks, false) && blocks.empty();
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::retireRoutingRulesForTunnel(const std::uint64_t interfaceLuid) noexcept
{
    try {
        if (!interfaceLuid) return false;
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        EngineHandle engine;
        if (!engine.open()) return false;
        Transaction transaction(engine.get());
        if (!transaction.begin() || !providerIsOwned(engine.get()) || !subLayerIsOwned(engine.get())) return false;
        std::vector<GUID> obsolete;
        for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
            const auto& layer = family == WireGuardAddressFamily::Ipv4 ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            FilterEnumHandle enumeration(engine.get());
            if (!enumeration.create(layer)) return false;
            for (;;) {
                FwpmOwnedMemory<FWPM_FILTER0*> page;
                UINT32 count = 0U;
                if (FwpmFilterEnum0(engine.get(), enumeration.get(), 64U, page.output(), &count) != ERROR_SUCCESS) return false;
                for (UINT32 i = 0U; i < count; ++i) {
                    const auto* filter = page.get()[i];
                    if (!filter || !hasOwnedTag(filter->providerData) || filter->providerData.data[4] != 6U) continue;
                    const auto* tag = filter->providerData.data;
                    std::uint64_t ownerLuid = 0U;
                    for (auto k = 0U; k < 8U; ++k) ownerLuid |= std::uint64_t(tag[8U + k]) << (k * 8U);
                    if (ownerLuid != interfaceLuid) continue;
                    WireGuardIpPrefix prefix{.address = {.family = family}, .prefixLength = tag[34]};
                    std::copy_n(tag + 36, 16U, prefix.address.bytes.begin());
                    const auto role = static_cast<WindowsWfpGuardFilterRole>(tag[5]);
                    WindowsWfpGuardFilter identity{.role = role, .family = family, .scopeLuid = ownerLuid,
                        .lanPrefix = prefix};
                    if (tag[35] != 0U) identity.conditions.push_back(
                        integerCondition(WindowsWfpGuardConditionKind::IpProtocol, tag[35]));
                    const auto expectedKey = filterKey(identity);
                    if (tag[6] != static_cast<std::uint8_t>(family) || !validRoutingPrefix(prefix) ||
                        !filter->providerKey || !sameGuid(*filter->providerKey, GuardProviderKey) ||
                        !sameGuid(filter->subLayerKey, GuardSubLayerKey) || !sameGuid(filter->filterKey, expectedKey) ||
                        filter->action.type != (isRoutingRulePermit(role) ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK)) return false;
                    obsolete.push_back(filter->filterKey);
                }
                if (count < 64U) break;
            }
        }
        return obsolete.empty() || (deleteFilters(engine.get(), obsolete) && transaction.commit());
    } catch (...) { return false; }
}

bool windowsWfpGuardNeedsForeignVpnInventory(const WindowsWfpGuardDesiredState& desired) noexcept
{
    return windowsWfpGuardNeedsLifetimeBarrier(desired) &&
        (!desired.inverseMode || desired.applicationsMode != SplitTunnelMode::Off);
}

bool detail::windowsWfpManagedAwgFilterIsRegistered(const FWPM_FILTER0& filter) noexcept
{
    return isRegisteredManagedAwgDynamicFilter(filter);
}

bool WindowsSystemWfpNativeApi::reconcileAuthorizedSelectorPolicyAtomically(
    const WindowsWfpGuardDesiredState& requested, const bool createIfAbsent) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        return reconcileReported(*state_, 1U, [&] {
            return state_->reconcile(requested, createIfAbsent, state_->requestedPersistent, true);
        });
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::prepareOpenPolicy(const bool createIfAbsent) noexcept
{
    return prepareOpenPolicyInScope(createIfAbsent, true);
}

bool WindowsSystemWfpNativeApi::prepareGlobalOpenPolicy(const bool createIfAbsent) noexcept
{
    return prepareOpenPolicyInScope(createIfAbsent, false);
}

bool WindowsSystemWfpNativeApi::prepareOpenPolicyInScope(const bool createIfAbsent, const bool includeRetainedSplit) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        state_->forgetSuspendedCoexistencePolicy();
        state_->retainedLifetimeTransition.reset();
        if (includeRetainedSplit && !state_->tunnelIpv6.close()) return false;
        const bool keepSessionSelectors = !includeRetainedSplit && state_->lastDesired && state_->lastDesired->inverseMode;
        state_->directLanEndpoint.reset();
        if (!state_->directLan.close()) return false;
        if (!keepSessionSelectors && !state_->dynamicEngine.close()) return false;
        EngineHandle engine;
        if (!engine.open()) return false;
        Transaction transaction(engine.get());
        if (!transaction.begin()) return false;
        std::vector<GUID> blocks;
        const auto livePermits = state_->livePermitKeys(engine.get());
        if (!collectExactlyOwnedBlocks(engine.get(), blocks, includeRetainedSplit, true, livePermits) ||
            !deleteFilters(engine.get(), blocks) || !transaction.commit()) return false;
        if (!keepSessionSelectors) {
            state_->forgetProjection();
            state_->persistent = false;
            state_->requestedPersistent = false;
            state_->protectionRequested = false;
            if (!state_->closeCoexistence()) return false;
        }
        if (createIfAbsent) {
            // Managed helpers may still need empty metadata, but an allocation
            // or metadata failure must never roll a successful BLOCK release
            // back. This second transaction cannot install any filter.
            SecurityDescriptor security;
            if (!security.create()) return false;
            if (providerStatus(engine.get()) == WindowsWfpGuardProviderStatus::DisabledOwned) {
                // Old disabled metadata cannot host a freshly observed live
                // managed endpoint. Recreate only fully recognised owned
                // objects, after the independent BLOCK release is durable.
                const auto inversePresent = readInversePolicyPresent(engine.get());
                if (!inversePresent || (!includeRetainedSplit && *inversePresent) ||
                    !eraseFiltersAndPrepareMetadata(engine.get(), true, security.get())) return false;
            } else {
                Transaction metadata(engine.get());
                if (!metadata.begin() || !providerIsOwned(engine.get()) || !subLayerIsOwned(engine.get()) ||
                    !addProviderAndSubLayer(engine.get(), security.get()) || !metadata.commit()) return false;
            }
        } else removeUnusedOpenMetadata(engine.get());
        return collectExactlyOwnedBlocks(engine.get(), blocks, includeRetainedSplit) && blocks.empty();
    } catch (...) { return false; }
}

bool WindowsSystemWfpNativeApi::observeOwnedBlocksAbsent() noexcept
{
    return observeOwnedBlockDebt() == WindowsWfpOwnedBlockObservation::Absent;
}

bool WindowsSystemWfpNativeApi::observeOwnedGlobalBlocksAbsent() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        EngineHandle engine;
        if (!engine.open()) return false;
        Transaction transaction(engine.get());
        std::vector<GUID> blocks;
        return transaction.begin() && collectExactlyOwnedBlocks(engine.get(), blocks, false) && blocks.empty();
    } catch (...) { return false; }
}

std::optional<bool> WindowsSystemWfpNativeApi::inversePolicyPresent() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        EngineHandle engine;
        if (!engine.open()) return std::nullopt;
        return readInversePolicyPresent(engine.get());
    } catch (...) { return std::nullopt; }
}

bool WindowsSystemWfpNativeApi::observeInverseProtection(
    const std::span<const WireGuardIpPrefix> requiredPrefixes) noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        EngineHandle engine;
        if (!engine.open()) return false;
        std::vector<GUID> installed;
        bool recognised = false;
        if (!collectOwnedFilters(engine.get(), installed, recognised) || !recognised) return false;
        std::vector<WireGuardIpPrefix> selected;
        for (const auto& key : installed) {
            FwpmOwnedMemory<FWPM_FILTER0> actual;
            if (FwpmFilterGetByKey0(engine.get(), &key, actual.output()) != ERROR_SUCCESS ||
                !actual.get() || !hasOwnedTag(actual.get()->providerData)) return false;
            const auto* tag = actual.get()->providerData.data;
            const auto role = static_cast<WindowsWfpGuardFilterRole>(tag[5]);
            if (role != WindowsWfpGuardFilterRole::InverseBlockIpv4 &&
                role != WindowsWfpGuardFilterRole::InverseBlockIpv6) continue;
            WireGuardIpPrefix prefix;
            prefix.address.family = role == WindowsWfpGuardFilterRole::InverseBlockIpv4
                ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6;
            prefix.prefixLength = tag[34];
            std::copy_n(tag + 36, 16U, prefix.address.bytes.begin());
            selected.push_back(prefix);
        }
        if (selected.empty()) return false;
        const auto desired = makeWindowsWfpGuardDesiredState({}, {}, false, true, selected);
        if (!desired) return false;
        if (std::ranges::any_of(requiredPrefixes, [&](const auto& prefix) {
                return std::ranges::find(desired->inversePrefixes, prefix) == desired->inversePrefixes.end();
            })) return false;
        return std::ranges::all_of(desired->filters, [&](const auto& filter) {
            // The helper observes independently of the service's BFE session.
            // Check the same owned filter, allowing exact dynamic lifetime.
            return filterMatches(engine.get(), filter, {}, false, true);
        });
    } catch (...) { return false; }
}

WindowsWfpOwnedBlockObservation WindowsSystemWfpNativeApi::observeOwnedBlockDebt() noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpNativeObservation);
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 5U);
        return state_->observeOwnedBlockDebtLocked();
    } catch (...) { return WindowsWfpOwnedBlockObservation::Unknown; }
}

std::string_view WindowsSystemWfpNativeApi::protectionConflictReason() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        switch (state_->coexistenceError) {
        case WindowsForeignVpnInventoryError::ForeignFullTunnel: return "foreign_vpn_full_tunnel";
        case WindowsForeignVpnInventoryError::UnsupportedTransport: return "foreign_vpn_transport_unsupported";
        case WindowsForeignVpnInventoryError::UntrustedTransport: return "foreign_vpn_transport_untrusted";
        case WindowsForeignVpnInventoryError::Unavailable:
        case WindowsForeignVpnInventoryError::OwnedIdentityUnavailable: return "foreign_vpn_inventory_unavailable";
        case WindowsForeignVpnInventoryError::None: break;
        }
        if (state_->directLanChoiceUnavailable) return "direct_lan_choice_unavailable";
        if (state_->directLanSnapshotUnavailable) return "direct_lan_snapshot_unavailable";
        return {};
    } catch (...) {}
    return {};
}

bool WindowsSystemWfpNativeApi::recognizeOwnedPolicyForRemoval() noexcept
{
    const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
    WindowsOwnedPolicyRemovalTransaction transaction;
    return recognizeWindowsWfpOwnedPolicyForRemoval(transaction);
}

std::optional<std::vector<WireGuardIpPrefix>>
WindowsSystemWfpNativeApi::retainedLanRoutes() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        EngineHandle engine;
        if (!engine.open()) {
            return std::nullopt;
        }
        Transaction transaction(engine.get());
        if (!transaction.begin() || !providerIsOwned(engine.get()) ||
            !subLayerIsOwned(engine.get())) {
            return std::nullopt;
        }
        // R5 recovery precedes interpretation: a direct action with an old
        // unknown tag cannot establish retained LAN/global intent. Retire only
        // those exact-owned obsolete actions, never foreign policy.
        std::vector<GUID> obsolete;
        if (!collectExactlyOwnedBlocks(engine.get(), obsolete, true, true, {}, true) ||
            !deleteFilters(engine.get(), obsolete)) return std::nullopt;
        std::vector<GUID> installed;
        bool recognised = true;
        if (!collectOwnedFilters(engine.get(), installed, recognised) || !recognised) {
            return std::nullopt;
        }
        const auto retained = readLanRoutes(engine.get(), installed);
        if (!retained || (!obsolete.empty() && !transaction.commit())) return std::nullopt;
        return retained;
    } catch (...) {
        return std::nullopt;
    }
}

bool WindowsSystemWfpNativeApi::releaseLanPolicy() noexcept
{
    try {
        const std::lock_guard lock(state_->mutex);
        const State::LeaseOwner owner(*state_, 2U);
        EngineHandle ordinary;
        if (!ordinary.open()) {
            return false;
        }
        const HANDLE engine = state_->dynamicEngine.get() != nullptr
            ? state_->dynamicEngine.get() : ordinary.get();
        Transaction transaction(engine);
        if (!transaction.begin() || !providerIsOwned(engine) ||
            !subLayerIsOwned(engine)) {
            return false;
        }
        std::vector<GUID> installed;
        bool recognised = true;
        if (!collectOwnedFilters(engine, installed, recognised) || !recognised ||
            !readLanRoutes(engine, installed)) {
            return false;
        }
        std::vector<GUID> blocks;
        for (const auto& key : installed) {
            FwpmOwnedMemory<FWPM_FILTER0> actual;
            if (FwpmFilterGetByKey0(engine, &key, actual.output()) != ERROR_SUCCESS ||
                actual.get() == nullptr || !hasOwnedTag(actual.get()->providerData)) {
                return false;
            }
            const auto role = static_cast<WindowsWfpGuardFilterRole>(
                actual.get()->providerData.data[5]);
            if (role == WindowsWfpGuardFilterRole::LanBlockIpv4) {
                blocks.push_back(key);
            } else if (isLanRole(role)) {
                // Also catches orphaned bootstrap permits after service restart.
                return false;
            }
        }
        // Do not remove the primary guard, its permits, provider or sublayer.
        const bool ok = deleteFilters(engine, blocks) && transaction.commit();
        if (ok && state_->lastDesired) {
            state_->lastDesired = makeWindowsWfpGuardDesiredState(
                state_->lastDesired->tunnels, {}, state_->lastDesired->globalGuardEnabled,
                state_->lastDesired->inverseMode, state_->lastDesired->inversePrefixes,
                state_->lastDesired->applicationsMode, state_->lastDesired->applications);
            state_->routingFiltersDirty = false;
        }
        return ok;
    } catch (...) {
        return false;
    }
}

bool removeWindowsWfpOwnedPolicy(
    IWindowsWfpNativeApi& nativeApi) noexcept
{
    return nativeApi.removeOwnedPolicy();
}

bool WindowsWireGuardWfpLeakGuard::setDirectLanChoice(
    const std::optional<WireGuardEndpoint>& endpoint, const bool choiceUnavailable)
{
    const std::lock_guard lock(mutex_);
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    if (!endpoint && !nativeApi_->setLanDns(std::nullopt)) return false;
    if (selectivePolicyActive()) return true;
    if (!blockingEnabled_.load(std::memory_order_acquire)) return true;
    return nativeApi_->setDirectLanChoice(endpoint, choiceUnavailable);
}

bool WindowsWireGuardWfpLeakGuard::setLanDns(const std::optional<WindowsLanDnsBinding>& binding) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (binding && (connectionProtectionStopped() || selectivePolicyActive() ||
                (blockingEnabled_ && binding->requiresNoBlocking) ||
                bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire) ||
                !std::ranges::any_of(tunnels_, [&](const auto& tunnel) {
                    return tunnel.interfaceLuid != binding->interfaceLuid && !tunnel.endpointOnly &&
                        !tunnel.viaPrimary && tunnel.lanRoutes.empty() &&
                        (!tunnel.routingRulesActive || tunnel.routingNoBlocking || tunnel.routingLanAccess);
                }))) return false;
        return nativeApi_->setLanDns(binding);
    } catch (...) { return false; }
}

WindowsWireGuardWfpLeakGuard::WindowsWireGuardWfpLeakGuard(
    std::shared_ptr<IWindowsWfpNativeApi> nativeApi)
    : nativeApi_(std::move(nativeApi))
{
    if (!nativeApi_) {
        throw std::invalid_argument(
            "WindowsWireGuardWfpLeakGuard requires a native API");
    }
}

bool WindowsWireGuardWfpLeakGuard::observeOpenLocked() noexcept
{
    if (openPolicyProven_) return true;
    openPolicyProven_ = nativeApi_->observeOwnedBlocksAbsent();
    if (openPolicyProven_) ownedBlockDebtConfirmed_ = false;
    return openPolicyProven_;
}

bool WindowsWireGuardWfpLeakGuard::releaseBootstrapGlobalPolicyLocked() noexcept
{
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    globalGuardEnabled_ = false;
    openPolicyProven_ = false;
    openPolicyInspectionDeferred_ = false;
    lastObservedDesired_.reset();
    return nativeApi_->removeOwnedGlobalBlocks();
}

bool WindowsWireGuardWfpLeakGuard::releaseOpenPolicyLocked(const bool prepare, const bool createIfAbsent) noexcept
{
    const bool fullRelease = selectivePolicyStopped_.load(std::memory_order_acquire) ||
        blockingInterrupted_.load(std::memory_order_acquire);
    openPolicyProven_ = false;
    const bool released = prepare
        ? (fullRelease ? nativeApi_->prepareOpenPolicy(createIfAbsent) : nativeApi_->prepareGlobalOpenPolicy(createIfAbsent))
        : (fullRelease ? nativeApi_->removeOwnedBlocks() : nativeApi_->removeOwnedGlobalBlocks());
    if (!released) return false;
    // A global-only mutation grants no authority over independent Q. Cache
    // full Open only after the separate full-scope observation proves it;
    // otherwise its matching global proof may succeed while Q remains held.
    if (observeOpenLocked()) return true;
    return !fullRelease && nativeApi_->observeOwnedGlobalBlocksAbsent();
}

bool WindowsWireGuardWfpLeakGuard::applyDesiredLocked(
    const WindowsWfpGuardDesiredState& requested, const bool createIfAbsent) noexcept
{
    if (blockingInterrupted_.load(std::memory_order_acquire)) {
        (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
        return observeOpenLocked();
    }
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    if (selectivePolicyRestorationPending_.load(std::memory_order_acquire))
        return !blockingEnabled_ && releaseBootstrapGlobalPolicyLocked();
    const auto projected = selectivePolicyActive()
        ? makeWindowsWfpGuardDesiredState(requested.tunnels, requested.retainedLanRoutes,
            false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_) : std::optional<WindowsWfpGuardDesiredState>{requested};
    if (!projected) return false;
    const auto& desired = *projected;
    const bool routingRules = hasRoutingRules(desired.tunnels);
    const bool retireRoutingRules = !routingRules && hasRoutingRules(tunnels_);
    if (routingRules || retireRoutingRules) {
        openPolicyProven_ = false;
        openPolicyInspectionDeferred_ = false;
        lastObservedDesired_.reset();
        // Retirement with the kill switch off publishes an empty WFP policy.
        // The live leg inventory and its independent DNS guard stay in place.
        // Projecting an ordinary guard from the legs first would arm a global
        // block and require unrelated foreign VPN transport proof.
        const bool retireOpen = retireRoutingRules && !blockingEnabled_;
        if (!nativeApi_->reconcileAtomically(retireOpen ? WindowsWfpGuardDesiredState{} : desired,
                createIfAbsent)) return false;
        if (blockingInterrupted_.load(std::memory_order_acquire)) {
            (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
            return false;
        }
        if (retireOpen)
            return nativeApi_->removeOwnedGlobalBlocks() && observeOpenLocked();
        ownedBlockDebtConfirmed_ = true;
        return true;
    }
    if (desired.inverseMode) {
        openPolicyProven_ = false;
        lastObservedDesired_.reset();
        const bool applied = nativeApi_->reconcileAtomically(desired, createIfAbsent);
        if (applied && std::ranges::any_of(desired.filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block;
            })) ownedBlockDebtConfirmed_ = true;
        if (!blockingInterrupted_.load(std::memory_order_acquire)) return applied;
        (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
        return false;
    }
    if (blockingEnabled_.load(std::memory_order_acquire)) {
        openPolicyProven_ = false;
        lastObservedDesired_.reset();
        const bool applied = nativeApi_->reconcileAtomically(desired, createIfAbsent);
        if (applied && std::ranges::any_of(desired.filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block;
            })) ownedBlockDebtConfirmed_ = true;
        if (blockingEnabled_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire)) return applied;
        // An emergency open can be published without this wrapper mutex.
        // A native implementation returning late must not leave its block.
        (void)nativeApi_->removeOwnedBlocks();
        return false;
    }
    // Never call the retained-policy reconciler in open mode: an old block
    // appearing during recovery must be released, not copied into a barrier.
    if (openPolicyProven_ || openPolicyInspectionDeferred_) return true;
    openPolicyProven_ = false;
    return releaseOpenPolicyLocked(true, createIfAbsent);
}

std::span<const WindowsWfpGuardTunnel> WindowsWireGuardWfpLeakGuard::tunnelDnsProtectionTunnelsLocked(
    const std::span<const WindowsWfpGuardTunnel> tunnels) const noexcept
{
    // Include deliberately leaves unselected traffic on the physical underlay.
    // Its DNS must take the same direct path; selected names still use the
    // separately owned NRPT resolver and its explicit tunnel DNS routes.
    if (inverseMode_.load(std::memory_order_acquire) ||
        applicationsMode_.load(std::memory_order_acquire) == SplitTunnelMode::Include) return {};
    return tunnels;
}

bool WindowsWireGuardWfpLeakGuard::observeDesiredLocked(
    const WindowsWfpGuardDesiredState& requested, const bool observeLiveTunnelDns) noexcept
{
    if (blockingInterrupted_.load(std::memory_order_acquire)) {
        (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
        return observeOpenLocked();
    }
    // NoBlocking selector maintenance deliberately observes an empty ordinary
    // kill-switch image. Its independent DNS guard still belongs to the live
    // payload inventory, which this explicit caller authority preserves.
    if (!nativeApi_->observeTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(observeLiveTunnelDns
            ? std::span<const WindowsWfpGuardTunnel>{tunnels_}
            : std::span<const WindowsWfpGuardTunnel>{requested.tunnels}))) return false;
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    if (selectivePolicyRestorationPending_.load(std::memory_order_acquire)) return false;
    const auto projected = selectivePolicyActive()
        ? makeWindowsWfpGuardDesiredState(requested.tunnels, requested.retainedLanRoutes,
            false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_) : std::optional<WindowsWfpGuardDesiredState>{requested};
    if (!projected) return false;
    const auto& desired = *projected;
    if (desired.inverseMode || hasRoutingRules(desired.tunnels)) return nativeApi_->observeExactly(desired);
    if (!blockingEnabled_) return openPolicyInspectionDeferred_ || observeOpenLocked();
    const auto observed = nativeApi_->observeExactlyState(desired);
    if (observed == WindowsWfpPolicyObservation::Matches) {
        try { lastObservedDesired_ = desired; } catch (...) { lastObservedDesired_.reset(); }
        return true;
    }
    if (observed == WindowsWfpPolicyObservation::Mismatch) lastObservedDesired_.reset();
    // Engine health may keep its last positively observed, unchanged policy
    // through an unavailable BFE read. Initial/new policy and real mismatch
    // still require fresh proof; the public protection observation stays Unknown.
    return observed == WindowsWfpPolicyObservation::Unavailable && lastObservedDesired_ == desired;
}

bool WindowsWireGuardWfpLeakGuard::install(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint)
{
    return install(interfaceLuid, endpoint, false);
}

bool WindowsWireGuardWfpLeakGuard::install(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const bool endpointTcp)
{
    const std::lock_guard<std::mutex> lock(mutex_);

    std::vector<WindowsWfpGuardTunnel> next = tunnels_;
    const auto existing = std::find_if(
        next.begin(),
        next.end(),
        [interfaceLuid](const WindowsWfpGuardTunnel& tunnel) {
            return tunnel.interfaceLuid == interfaceLuid;
        });
    if (existing != next.end()) {
        if (!existing->lanRoutes.empty() || existing->agentManagedEndpoint) {
            return false;
        }
        existing->endpoint = endpoint;
        existing->endpointTcp = endpointTcp;
        existing->endpointOnly = false;
    } else {
        next.push_back({
            .interfaceLuid = interfaceLuid,
            .endpoint = endpoint,
            .endpointTcp = endpointTcp,
        });
    }

    const auto desired = makeWindowsWfpGuardDesiredState(
        next,
        std::span<const WireGuardIpPrefix>{},
        globalGuardEnabled_);
    if (!desired.has_value() ||
        !applyDesiredLocked(*desired)) {
        return false;
    }

    if (!nativeApi_->reconcileTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(desired->tunnels))) return false;
    tunnels_ = desired->tunnels;
    globalGuardEnabled_ = desired->globalGuardEnabled;
    return true;
}

bool WindowsWireGuardWfpLeakGuard::remove(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);

        if (!std::ranges::any_of(tunnels_, [&](const auto& tunnel) { return tunnel.interfaceLuid == interfaceLuid; }) &&
            !nativeApi_->retireRoutingRulesForTunnel(interfaceLuid)) return false;

        std::vector<WindowsWfpGuardTunnel> next;
        next.reserve(tunnels_.size());
        for (const WindowsWfpGuardTunnel& tunnel : tunnels_) {
            if (tunnel.interfaceLuid != interfaceLuid) {
                next.push_back(tunnel);
            }
        }

        // Reconciling down to the remaining tunnels, not tearing the guard
        // down. Removing the last tunnel still leaves the block installed:
        // stopping one tunnel is not a request to stop protecting the machine.
        const auto desired =
            makeWindowsWfpGuardDesiredState(
                next,
                std::span<const WireGuardIpPrefix>{},
                globalGuardEnabled_);
        if (!desired.has_value() ||
            !applyDesiredLocked(*desired, false)) {
            return false;
        }

        if (!nativeApi_->reconcileTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(desired->tunnels))) return false;
        auto limited = ipv6LimitedPayloads_;
        if (routingRulesPublicationStopped()) limited.clear();
        else std::erase(limited, interfaceLuid);
        if (!nativeApi_->reconcileTunnelIpv6Protection(desired->tunnels, limited)) return false;
        ipv6LimitedPayloads_ = std::move(limited);
        tunnels_ = desired->tunnels;
        globalGuardEnabled_ = desired->globalGuardEnabled && (blockingEnabled_ || hasRoutingRules(tunnels_));
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardWfpLeakGuard::setSessionIpv6Protection(const std::uint64_t interfaceLuid,
    const bool limited) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (routingRulesPublicationStopped() || !std::ranges::any_of(tunnels_, [&](const auto& tunnel) {
                return tunnel.interfaceLuid == interfaceLuid && !tunnel.endpointOnly;
            })) return false;
        auto next = ipv6LimitedPayloads_;
        std::erase(next, interfaceLuid);
        if (limited) next.push_back(interfaceLuid);
        if (!nativeApi_->reconcileTunnelIpv6Protection(tunnels_, next)) return false;
        ipv6LimitedPayloads_ = std::move(next);
        return nativeApi_->observeTunnelIpv6Protection();
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::observeSessionIpv6Protection() noexcept
{
    return nativeApi_->observeTunnelIpv6Protection();
}

bool WindowsWireGuardWfpLeakGuard::observe(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint)
{
    const std::lock_guard<std::mutex> lock(mutex_);

    const bool known = std::any_of(
        tunnels_.begin(),
        tunnels_.end(),
        [interfaceLuid, &endpoint](
            const WindowsWfpGuardTunnel& tunnel) {
            return tunnel.interfaceLuid == interfaceLuid &&
                tunnel.endpoint == endpoint && tunnel.lanRoutes.empty() &&
                !tunnel.endpointOnly && !tunnel.agentManagedEndpoint;
        });
    if (!known) {
        return false;
    }

    const auto desired =
        makeWindowsWfpGuardDesiredState(
            tunnels_,
            std::span<const WireGuardIpPrefix>{},
            globalGuardEnabled_);
    return desired.has_value() &&
        observeDesiredLocked(*desired);
}

bool WindowsWireGuardWfpLeakGuard::installAgentManagedTunnel(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
{
    return installAgentManaged(interfaceLuid, endpoint, false);
}

bool WindowsWireGuardWfpLeakGuard::installAgentManagedEndpointOnly(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
{
    return installAgentManaged(interfaceLuid, endpoint, true);
}

bool WindowsWireGuardWfpLeakGuard::installAgentManaged(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
    const bool endpointOnly)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    auto next = tunnels_;
    const WindowsWfpGuardTunnel expected{.interfaceLuid = interfaceLuid,
        .endpoint = endpoint, .endpointOnly = endpointOnly, .agentManagedEndpoint = true};
    const auto existing = std::find_if(next.begin(), next.end(),
        [interfaceLuid](const auto& tunnel) { return tunnel.interfaceLuid == interfaceLuid; });
    if (existing != next.end()) {
        if (!existing->agentManagedEndpoint || existing->endpoint != endpoint ||
            !existing->lanRoutes.empty() || existing->endpointTcp || existing->viaPrimary) return false;
        existing->endpointOnly = endpointOnly;
        if (endpointOnly) {
            existing->bypassRoutes.clear();
            existing->routingDirect.clear();
            existing->routingDirectUnderlayLuid = 0U;
        }
    } else next.push_back(expected);
    const auto desired = makeWindowsWfpGuardDesiredState(next, {}, true);
    if (!desired || !applyDesiredLocked(*desired) ||
        !nativeApi_->reconcileTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(desired->tunnels)) ||
        (!ipv6LimitedPayloads_.empty() &&
            !nativeApi_->reconcileTunnelIpv6Protection(desired->tunnels, ipv6LimitedPayloads_)) ||
        !nativeApi_->observeTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(desired->tunnels)) ||
        !observeDesiredLocked(*desired)) return false;
    tunnels_ = desired->tunnels;
    globalGuardEnabled_ = true;
    return true;
}

bool WindowsWireGuardWfpLeakGuard::observeAgentManagedTunnel(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
{
    return observeAgentManaged(interfaceLuid, endpoint, false);
}

bool WindowsWireGuardWfpLeakGuard::observeAgentManagedEndpointOnly(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
{
    return observeAgentManaged(interfaceLuid, endpoint, true);
}

bool WindowsWireGuardWfpLeakGuard::observeAgentManaged(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
    const bool endpointOnly)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const bool known = std::any_of(tunnels_.begin(), tunnels_.end(),
        [interfaceLuid, &endpoint, endpointOnly](const auto& tunnel) {
            return tunnel.interfaceLuid == interfaceLuid && tunnel.endpoint == endpoint &&
                tunnel.agentManagedEndpoint && tunnel.endpointOnly == endpointOnly &&
                tunnel.lanRoutes.empty() && !tunnel.endpointTcp && !tunnel.viaPrimary;
        });
    if (!known) return false;
    const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, globalGuardEnabled_);
    return desired && observeDesiredLocked(*desired);
}

bool WindowsWireGuardWfpLeakGuard::installEndpointOnly(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint,
    const bool endpointTcp)
{
    return installEndpointOnlyInternal(interfaceLuid, endpoint, endpointTcp, 0U, {});
}

bool WindowsWireGuardWfpLeakGuard::installWireGuardStandbyTransport(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const std::uint64_t underlayLuid)
{
    auto app = nativeApi_->currentApplicationId();
    if (!underlayLuid || !app || app->empty()) return false;
    return installEndpointOnlyInternal(interfaceLuid, endpoint, false, underlayLuid, std::move(*app));
}

bool WindowsWireGuardWfpLeakGuard::installEndpointOnlyInternal(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const bool endpointTcp, const std::uint64_t underlayLuid,
    std::vector<std::uint8_t> applicationId)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<WindowsWfpGuardTunnel> next = tunnels_;
    const auto existing = std::find_if(
        next.begin(), next.end(),
        [interfaceLuid](const WindowsWfpGuardTunnel& tunnel) {
            return tunnel.interfaceLuid == interfaceLuid;
        });
    WindowsWfpGuardTunnel tunnel{
        .interfaceLuid = interfaceLuid,
        .endpoint = endpoint,
        .endpointTcp = endpointTcp,
        .endpointOnly = true,
        .endpointUnderlayLuid = underlayLuid,
        .endpointApplicationId = std::move(applicationId),
    };
    if (existing != next.end()) {
        if (!existing->lanRoutes.empty() || existing->agentManagedEndpoint) {
            return false;
        }
        existing->endpoint = endpoint;
        existing->endpointTcp = endpointTcp;
        existing->endpointOnly = true;
        if (underlayLuid) {
            existing->endpointUnderlayLuid = underlayLuid;
            existing->endpointApplicationId = std::move(tunnel.endpointApplicationId);
        }
        existing->bypassRoutes.clear();
        existing->routingDirect.clear();
        existing->routingDirectUnderlayLuid = 0U;
    } else {
        next.push_back(std::move(tunnel));
    }
    const auto desired = makeWindowsWfpGuardDesiredState(
        next,
        std::span<const WireGuardIpPrefix>{},
        globalGuardEnabled_);
    if (!desired.has_value() ||
        !applyDesiredLocked(*desired)) {
        return false;
    }
    if (!nativeApi_->reconcileTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(desired->tunnels))) return false;
    if (!ipv6LimitedPayloads_.empty() &&
        !nativeApi_->reconcileTunnelIpv6Protection(desired->tunnels, ipv6LimitedPayloads_)) return false;
    tunnels_ = desired->tunnels;
    globalGuardEnabled_ = desired->globalGuardEnabled;
    return true;
}

bool WindowsWireGuardWfpLeakGuard::observeEndpointOnly(
    const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint,
    const bool endpointTcp)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (std::ranges::none_of(tunnels_, [&](const auto& tunnel) {
        return tunnel.interfaceLuid == interfaceLuid && tunnel.endpoint == endpoint &&
            tunnel.endpointOnly && tunnel.endpointTcp == endpointTcp &&
            tunnel.lanRoutes.empty() && !tunnel.agentManagedEndpoint;
    })) {
        return false;
    }
    const auto desired = makeWindowsWfpGuardDesiredState(
        tunnels_,
        std::span<const WireGuardIpPrefix>{},
        globalGuardEnabled_);
    return desired.has_value() && observeDesiredLocked(*desired);
}

bool WindowsWireGuardWfpLeakGuard::setBypass(
    const std::uint64_t interfaceLuid,
    const std::vector<WireGuardIpPrefix>& prefixes)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (inverseMode_.load(std::memory_order_acquire) && !prefixes.empty()) return false;

    std::vector<WindowsWfpGuardTunnel> next = tunnels_;
    const auto existing = std::find_if(next.begin(), next.end(),
        [interfaceLuid](const WindowsWfpGuardTunnel& tunnel) {
            return tunnel.interfaceLuid == interfaceLuid;
        });
    if (existing == next.end()) {
        // Terminal DNS/policy withdrawal may retire tunnel metadata before
        // adapter rollback removes its bypass routes. An empty withdrawal is
        // idempotent only with fresh, full-scope native Open and DNS absence.
        const bool terminal = routingRulesPublicationStopped();
        return prefixes.empty() && terminal && nativeApi_->observeOwnedBlocksAbsent() &&
            nativeApi_->observeTunnelDnsProtection({});
    }
    if (!existing->lanRoutes.empty()) {
        return false;
    }
    existing->bypassRoutes = prefixes;
    const auto desired = makeWindowsWfpGuardDesiredState(
        next,
        std::span<const WireGuardIpPrefix>{},
        globalGuardEnabled_);
    if (!desired.has_value() || !applyDesiredLocked(*desired)) {
        return false;
    }
    tunnels_ = desired->tunnels;
    globalGuardEnabled_ = desired->globalGuardEnabled;
    return true;
}

bool WindowsWireGuardWfpLeakGuard::setRoutingRules(const std::uint64_t interfaceLuid,
    const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
    const std::vector<WindowsRoutingRuleBlock>& block, const std::uint64_t directUnderlayLuid, const bool active,
    const bool lanAccess)
{
    try {
        const std::lock_guard lock(mutex_);
        const bool terminal = routingRulesPublicationStopped();
        if (active && (terminal || selectivePolicyConfigured() ||
                bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire))) return false;

        auto next = tunnels_;
        const auto leg = std::ranges::find(next, interfaceLuid, &WindowsWfpGuardTunnel::interfaceLuid);
        if (leg == next.end()) return !active && terminal && nativeApi_->observeOwnedBlocksAbsent();
        leg->routingRulesActive = active;
        leg->routingLanAccess = active && lanAccess;
        leg->routingNoBlocking = active && !blockingEnabled_;
        leg->routingDirectUnderlayLuid = directUnderlayLuid;
        leg->routingDirect = direct;
        leg->routingProxy = proxy;
        leg->routingBlock = block;
        const auto desired = makeWindowsWfpGuardDesiredState(next, {}, globalGuardEnabled_);
        if (!desired) return false;
        if (active && !lanAccess && blockingEnabled_ && !nativeApi_->setLanDns(std::nullopt)) return false;
        const bool open = !active && !hasRoutingRules(desired->tunnels) && !blockingEnabled_;
        const bool alreadyObserved = desired->tunnels == tunnels_ &&
            (open ? observeOpenLocked() : nativeApi_->observeExactly(*desired));
        if (!alreadyObserved && !applyDesiredLocked(*desired)) return false;
        // Keep the new metadata even when readback fails. A subsequent
        // rollback must retire what was published, rather than the old image.
        tunnels_ = desired->tunnels;
        globalGuardEnabled_ = desired->globalGuardEnabled && (blockingEnabled_ || hasRoutingRules(tunnels_));
        if (open) return observeOpenLocked();
        return !blockingInterrupted_.load(std::memory_order_acquire) && nativeApi_->observeExactly(*desired);
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::updateRoutingRules(const std::uint64_t luid,
    const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
    const std::vector<WindowsRoutingRuleBlock>& block, const std::uint64_t underlay, const bool lan)
{
    try {
        const std::lock_guard lock(mutex_);
        if (routingRulesPublicationStopped() ||
            bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        const auto current = std::ranges::find(tunnels_, luid, &WindowsWfpGuardTunnel::interfaceLuid);
        if (current == tunnels_.end() || !current->routingRulesActive || current->routingLanAccess != lan) return false;
        auto next = *current;
        next.routingDirect = direct;
        next.routingProxy = proxy;
        next.routingBlock = block;
        next.routingDirectUnderlayLuid = underlay;
        if (!normalizeRoutingRules(next)) return false;
        if (next == *current) return true;
        if (!nativeApi_->updateRoutingRulesAtomically(next)) return false;
        *current = std::move(next);
        return !routingRulesPublicationStopped();
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::retireRoutingRulesForStop(const std::uint64_t interfaceLuid) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        // Under terminal Stop authority, verify the independent opening
        // instead of publishing a restricted image of a retired policy.
        return routingRulesPublicationStopped() &&
            nativeApi_->observeOwnedBlocksAbsent() && nativeApi_->observeTunnelDnsProtection({}) &&
            nativeApi_->retireRoutingRulesForTunnel(interfaceLuid);
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::setInversePolicy(const bool enabled,
    const std::vector<WireGuardIpPrefix>& prefixes)
{
    const std::lock_guard lock(mutex_);
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    if ((!enabled && !prefixes.empty()) ||
        (enabled && std::ranges::any_of(tunnels_, [](const auto& tunnel) {
            return !tunnel.bypassRoutes.empty();
        }))) return false;
    // Selective protection is independent of the global protection mode.
    // Only owner Stop/terminal interruption revokes its publication authority.
    const auto appMode = pendingApplicationsMode_.value_or(applicationsMode_.load(std::memory_order_acquire));
    const auto& apps = pendingApplicationsMode_ ? pendingApplications_ : applications_;
    const bool dormant = selectivePolicyStopped_.load(std::memory_order_acquire);
    const bool selective = enabled || appMode != SplitTunnelMode::Off;
    const bool tunnelDnsDefault = !inverseMode_.load(std::memory_order_acquire) &&
        applicationsMode_.load(std::memory_order_acquire) != SplitTunnelMode::Include;
    const bool nextTunnelDnsDefault = !enabled && appMode != SplitTunnelMode::Include;
    const bool dnsModeChanged = tunnelDnsDefault != nextTunnelDnsDefault;
    // Removing the final selector is an atomic transition back to the active
    // global mode. Bootstrap may retain an old global guard, but its wrapper
    // default and a stopped preference have no authority to create a new one.
    const bool requestedGlobal = !selective && !dormant && blockingEnabled_ &&
        (globalGuardEnabled_ || (!selectivePolicyRestorationPending_.load(std::memory_order_acquire) &&
            selectivePolicyActive()));
    // Ordinary tunnel presence derives a global BLOCK in the canonical builder.
    // NoBlocking selector retirement must instead publish a genuinely open
    // native image; the wrapper still retains its live tunnel/bypass state.
    const bool ordinaryOpen = !selective && !blockingEnabled_;
    const auto desired = makeWindowsWfpGuardDesiredState(ordinaryOpen ? std::span<const WindowsWfpGuardTunnel>{}
        : std::span<const WindowsWfpGuardTunnel>{tunnels_}, {}, requestedGlobal, selective, prefixes, appMode, apps);
    const bool provedOrdinaryOpenRefresh = ordinaryOpen && !selectivePolicyActive() && openPolicyProven_ &&
        !selectivePolicyRestorationPending_.load(std::memory_order_acquire);
    // Stop keeps selector preferences dormant until the next admitted Connect
    // proves cleanup and resets the interruption fence. An explicit policy
    // update may replace this cached preference before that reset: it performs
    // no native publication and must not prevent Connect from reaching reset.
    if (!dormant && blockingInterrupted_.load(std::memory_order_acquire) && desired &&
        std::ranges::any_of(desired->filters, [](const auto& filter) { return filter.action == WindowsWfpGuardAction::Block; })) {
        (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
        return false;
    }
    if (!desired) return false;
    if (!provedOrdinaryOpenRefresh) openPolicyProven_ = false;
    openPolicyInspectionDeferred_ = false;
    lastObservedDesired_.reset();
    // Protect the newly tunnel-default DNS path before publishing its selector
    // transition. A refused selector commit restores the previous direct DNS
    // image; that cleanup is also retryable if its native publication fails.
    const bool preparedTunnelDns = !dormant && dnsModeChanged && nextTunnelDnsDefault;
    if (preparedTunnelDns && !nativeApi_->reconcileTunnelDnsProtection(tunnels_)) return false;
    if (!dormant && !(provedOrdinaryOpenRefresh ? applyDesiredLocked(*desired)
        : nativeApi_->reconcileAuthorizedSelectorPolicyAtomically(*desired))) {
        if (preparedTunnelDns) tunnelDnsReconciliationPending_ = !nativeApi_->reconcileTunnelDnsProtection({});
        return false;
    }
    if (!dormant && std::ranges::any_of(desired->filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        })) ownedBlockDebtConfirmed_ = true;
    if (!dormant && blockingInterrupted_.load(std::memory_order_acquire)) {
        (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
        return false;
    }
    inversePrefixes_ = desired->inversePrefixes;
    inverseMode_.store(enabled, std::memory_order_release);
    globalGuardEnabled_ = desired->globalGuardEnabled;
    applications_ = desired->applications;
    applicationsMode_.store(appMode, std::memory_order_release);
    pendingApplicationsMode_.reset(); pendingApplications_.clear();
    selectivePolicyRestorationPending_.store(false, std::memory_order_release);
    lastObservedDesired_.reset();
    // Include withdrawal follows the selector commit. Retain that committed
    // authority if DNS publication fails, and retry it on the same-mode call.
    // Unchanged selector refreshes never rewrite a healthy live DNS policy.
    if (!dormant && ((dnsModeChanged && !nextTunnelDnsDefault) || tunnelDnsReconciliationPending_)) {
        tunnelDnsReconciliationPending_ = true;
        if (!nativeApi_->reconcileTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(tunnels_))) return false;
        tunnelDnsReconciliationPending_ = false;
    }
    if (!dormant && !provedOrdinaryOpenRefresh &&
        !nativeApi_->observeTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(tunnels_))) return false;
    // The transaction already committed this selector authority. Keep its
    // projection through unavailable readback so ordinary NoBlocking cleanup
    // cannot mistake the newly installed Q for an unselected policy.
    const bool observed = dormant || (provedOrdinaryOpenRefresh ? observeDesiredLocked(*desired, true)
        : nativeApi_->observeExactly(*desired));
    if (!dormant && blockingInterrupted_.load(std::memory_order_acquire)) {
        (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
        return false;
    }
    return observed;
}

namespace {

std::vector<std::vector<std::uint8_t>> resolveApplicationIdentities(IWindowsWfpNativeApi& native,
    const std::vector<std::string>& executables)
{
    std::vector<std::vector<std::uint8_t>> applications;
    for (const auto& executable : executables) {
        auto application = native.applicationIdForExecutable(executable);
        // A missing image grants no selector. Several saved Squirrel paths
        // can also converge on one current image across an upgrade.
        if (!application || application->empty() || application->size() > 8192U ||
            std::ranges::find(applications, *application) != applications.end()) continue;
        applications.push_back(std::move(*application));
    }
    return applications;
}

} // namespace

bool WindowsWireGuardWfpLeakGuard::stageDormantPolicy(const SplitTunnelPolicy& policy,
    const std::vector<WireGuardIpPrefix>& learned)
{
    const std::lock_guard lock(mutex_);
    if (!selectivePolicyStopped_.load(std::memory_order_acquire) || !isValidSplitTunnelPolicy(policy)) return false;
    auto applications = resolveApplicationIdentities(*nativeApi_, policy.executables);
    std::vector<WireGuardIpPrefix> prefixes;
    const auto append = [&](const WireGuardIpPrefix& prefix) {
        if (std::ranges::find(prefixes, prefix) == prefixes.end()) prefixes.push_back(prefix);
    };
    if (policy.mode == SplitTunnelMode::Include) {
        for (const auto& prefix : policy.prefixes) {
            WireGuardIpPrefix native{.prefixLength = prefix.length};
            for (std::size_t i = 0U; i < 4U; ++i)
                native.address.bytes[i] = static_cast<std::uint8_t>(prefix.address >> (24U - i * 8U));
            append(native);
        }
        for (const auto& prefix : policy.ipv6Prefixes)
            append({{WireGuardAddressFamily::Ipv6, prefix.address}, prefix.length});
        for (const auto& prefix : learned) append(prefix);
    } else if (!learned.empty()) {
        // Exclude DNS answers are bypass authority, never inverse BLOCK
        // selectors. The network policy publishes their routes after resume.
        if (policy.mode != SplitTunnelMode::Exclude || policy.domains.empty() ||
            learned.size() > 128U || !std::ranges::all_of(learned, [](const auto& prefix) {
                return prefix.address.family == WireGuardAddressFamily::Ipv4 && prefix.prefixLength == 32U &&
                    isCanonicalAddress(prefix.address) &&
                    isPublicSplitTunnelPrefix({windowsForeignIpv4Number(prefix.address), 32U});
            })) return false;
    }
    // These are preferences only. Preserve every interruption, debt and
    // bootstrap fence; beginConnectionProtection still needs cleanup proof.
    inversePrefixes_ = std::move(prefixes);
    inverseMode_.store(policy.mode == SplitTunnelMode::Include, std::memory_order_release);
    applications_ = std::move(applications);
    applicationsMode_.store(policy.applicationsMode, std::memory_order_release);
    pendingApplicationsMode_.reset(); pendingApplications_.clear();
    dormantPolicyStaged_ = true;
    return true;
}

bool WindowsWireGuardWfpLeakGuard::setApplicationPolicy(const SplitTunnelMode mode,
    const std::vector<std::string>& executables)
{
    const std::lock_guard lock(mutex_);
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    if ((mode != SplitTunnelMode::Off && mode != SplitTunnelMode::Include && mode != SplitTunnelMode::Exclude) ||
        (mode == SplitTunnelMode::Off && !executables.empty()) || executables.size() > MaximumSplitTunnelExecutables ||
        !std::ranges::all_of(executables, isValidSplitTunnelExecutable)) return false;
    // Stage only. setInversePolicy publishes addresses and these executable
    // identities together, so crash recovery never deletes one selector kind
    // while waiting for the other to be rebuilt from the durable authority.
    pendingApplications_ = resolveApplicationIdentities(*nativeApi_, executables);
    pendingApplicationsMode_ = mode;
    return true;
}

LocalAgentError WindowsWireGuardWfpLeakGuard::withLiveApplicationProtection(
    const SplitTunnelPolicy& previous, const SplitTunnelPolicy& next,
    const LiveApplicationProtectionApply& apply) noexcept
{
    using Error = LocalAgentError;
    try {
        if (!apply || next.applicationsMode == SplitTunnelMode::Off ||
            previous.applicationsMode != next.applicationsMode ||
            !isValidSplitTunnelPolicy(previous) || !isValidSplitTunnelPolicy(next))
            return Error::RoutingRulesApplyFailed;

        const auto mode = next.applicationsMode;
        using Applications = std::vector<std::vector<std::uint8_t>>;
        Applications oldApplications;
        {
            const std::lock_guard lock(mutex_);
            if (routingRulesPublicationStopped()) return Error::Rejected;
            if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire) ||
                selectivePolicyRestorationPending_.load(std::memory_order_acquire) ||
                applicationsMode_.load(std::memory_order_acquire) != mode ||
                pendingApplicationsMode_ || tunnels_.empty()) return Error::RoutingRulesApplyFailed;
            oldApplications = applications_;
        }

        // A live update needs one literal path shared by WFP and Xray.
        // In particular a historical Squirrel path must not silently grant a
        // direct exemption to an image that the process matcher never sees.
        Applications newApplications;
        auto priorProof = Applications{};
        for (const auto& executable : previous.executables) {
            if (auto id = nativeApi_->applicationIdForLiveExecutable(executable)) {
                if (!id->empty()) priorProof.push_back(std::move(*id));
            } else if (nativeApi_->applicationIdForExecutable(executable)) {
                return Error::RoutingRulesApplyFailed;
            }
        }
        for (const auto& executable : next.executables) {
            auto id = nativeApi_->applicationIdForLiveExecutable(executable);
            if (!id || id->empty()) return Error::RoutingRulesApplyFailed;
            newApplications.push_back(std::move(*id));
        }
        std::ranges::sort(oldApplications);
        std::ranges::sort(priorProof);
        std::ranges::sort(newApplications);
        if (priorProof != oldApplications ||
            std::ranges::adjacent_find(newApplications) != newApplications.end()) return Error::RoutingRulesApplyFailed;

        Applications protectionUnion;
        if (mode == SplitTunnelMode::Include) {
            std::ranges::set_union(oldApplications, newApplications, std::back_inserter(protectionUnion));
        } else {
            // These are direct exemptions. Intersect them so the complement
            // covers every old and new VPN-only identity throughout the swap.
            std::ranges::set_intersection(oldApplications, newApplications, std::back_inserter(protectionUnion));
        }

        const auto install = [&](const Applications& selected) noexcept {
            try {
                const std::lock_guard lock(mutex_);
                if (routingRulesPublicationStopped() ||
                    bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire) ||
                    applicationsMode_.load(std::memory_order_acquire) != mode || pendingApplicationsMode_) return false;
                auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true,
                    inversePrefixes_, mode, selected);
                if (!desired) return false;
                auto applied = desired->applications;
                if (!nativeApi_->reconcileAuthorizedSelectorPolicyAtomically(*desired)) return false;
                // Reconciliation has committed even if readback then fails.
                // Keep its image available to concurrent route notifications.
                applications_ = std::move(applied);
                lastObservedDesired_.reset();
                if (std::ranges::any_of(desired->filters, [](const auto& filter) {
                        return filter.action == WindowsWfpGuardAction::Block;
                    })) ownedBlockDebtConfirmed_ = true;
                return nativeApi_->observeExactly(*desired) &&
                    nativeApi_->observeTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(tunnels_)) &&
                    !routingRulesPublicationStopped();
            } catch (...) { return false; }
        };
        if (!install(protectionUnion)) {
            if (routingRulesPublicationStopped()) return Error::Rejected;
            return install(oldApplications) ? Error::RoutingRulesApplyFailed : Error::RoutingRulesRollbackFailed;
        }
        bool finalInstalled = false;
        const std::function<bool()> installFinal = [&] {
            finalInstalled = install(newApplications);
            return finalInstalled;
        };
        const std::function<bool()> restoreUnion = [&] {
            finalInstalled = false;
            return install(protectionUnion);
        };
        auto result = Error::RoutingRulesApplyFailed;
        try { result = apply(installFinal, restoreUnion); } catch (...) {}
        if (result == Error::None)
            return finalInstalled ? Error::None : Error::RoutingRulesRollbackFailed;
        if (result == Error::RoutingRulesRollbackFailed) return result;
        if (routingRulesPublicationStopped()) return Error::Rejected;
        // The capture engine confirmed rollback. Until then the VPN-only
        // union must remain installed, even when cleanup cannot be verified.
        return install(oldApplications) ? result : Error::RoutingRulesRollbackFailed;
    } catch (...) { return Error::RoutingRulesApplyFailed; }
}

std::vector<WindowsWfpGuardTunnel>
WindowsWireGuardWfpLeakGuard::tunnels() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return tunnels_;
}

std::size_t
WindowsWireGuardWfpLeakGuard::tunnelCount() const noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        return tunnels_.size();
    } catch (...) {
        // Reporting zero would invite the caller to tear the guard down.
        return MaximumWindowsWfpGuardTunnels;
    }
}

bool WindowsWireGuardWfpLeakGuard::armAndObserveGlobalGuard() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return awgNativeFailure(2700U);
        if (selectivePolicyActive() && !blockingInterrupted_.load(std::memory_order_acquire)) {
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
            if (!desired) return awgNativeFailure(2701U);
            if (!applyDesiredLocked(*desired)) return awgNativeFailure(2702U);
            return observeDesiredLocked(*desired) || awgNativeFailure(2703U);
        }
        if (!blockingEnabled_) {
            if (openPolicyProven_ || openPolicyInspectionDeferred_) return true;
            const auto open = makeWindowsWfpGuardDesiredState({});
            if (!open) return awgNativeFailure(2704U);
            return applyDesiredLocked(*open) || awgNativeFailure(2705U);
        }
        const auto retained = nativeApi_->retainedLanRoutes();
        if (!retained) return awgNativeFailure(2706U);
        const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, *retained, true);
        if (!desired) return awgNativeFailure(2707U);
        if (!applyDesiredLocked(*desired)) return awgNativeFailure(2708U);
        // A failed readback still leaves a native protection obligation.
        tunnels_ = desired->tunnels;
        globalGuardEnabled_ = true;
        if (!nativeApi_->observeExactly(*desired)) return awgNativeFailure(2709U);
        return nativeApi_->observeProtectionPolicy() == WindowsWfpProtectionObservation::Protected || awgNativeFailure(2710U);
    } catch (...) { return awgNativeFailure(2711U); }
}

bool WindowsWireGuardWfpLeakGuard::setProtectionPersistence(const bool persistent) noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (persistent && !nativeApi_->setSessionOnlyPolicyLifetime(false)) return false;
        if (selectivePolicyRestorationPending_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire))
            return !persistent && !blockingEnabled_ && releaseBootstrapGlobalPolicyLocked();
        if ((selectivePolicyActive() || hasRoutingRules(tunnels_)) && !blockingInterrupted_.load(std::memory_order_acquire))
            // Preserve the owner's requested lifetime for selector Off.
            return nativeApi_->setProtectionPersistence(persistent);
        // A failed open cleanup may leave cached native protection. Asking
        // its ordinary lifetime setter to migrate that cache would arm a
        // transition barrier, despite the wrapper already selecting open mode.
        if (!blockingEnabled_) return openPolicyInspectionDeferred_ || observeOpenLocked();
        return nativeApi_->setProtectionPersistence(persistent);
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::setBlockingEnabled(const bool enabled) noexcept
{
    return setBlockingEnabled(enabled, !enabled);
}

bool WindowsWireGuardWfpLeakGuard::setBlockingEnabled(const bool enabled, const bool sessionOnly) noexcept
{
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
    if (!enabled) blockingEnabled_.store(false, std::memory_order_release);
    try {
        std::unique_lock inspectionModeLock(openInspectionModeMutex_, std::defer_lock);
        if (enabled) inspectionModeLock.lock();
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (enabled && blockingInterrupted_.load(std::memory_order_acquire)) return false;
        if (!nativeApi_->setSessionOnlyPolicyLifetime(sessionOnly)) return false;
        if (enabled && !blockingEnabled_ && !nativeApi_->setLanDns(std::nullopt)) return false;
        if (selectivePolicyRestorationPending_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire))
            return !enabled && releaseBootstrapGlobalPolicyLocked();
        // Mode preference changes after Stop cannot restore selected BLOCKs.
        // Keep them dormant until a new admitted connection, while allowing
        // the existing non-selective mode-selection contract to continue.
        if (enabled && selectivePolicyStopped_.load(std::memory_order_acquire) && selectivePolicyConfigured()) {
            blockingEnabled_.store(false, std::memory_order_release);
            globalGuardEnabled_ = false;
            return (openPolicyProven_ || openPolicyInspectionDeferred_) ||
                (nativeApi_->removeOwnedBlocks() && observeOpenLocked());
        }
        if (selectivePolicyActive() && !blockingInterrupted_.load(std::memory_order_acquire)) {
            blockingEnabled_.store(enabled, std::memory_order_release);
            openPolicyInspectionDeferred_ = false;
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
            return desired && applyDesiredLocked(*desired) && observeDesiredLocked(*desired);
        }
        if (hasRoutingRules(tunnels_) && !selectivePolicyStopped_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire)) {
            blockingEnabled_.store(enabled, std::memory_order_release);
            auto next = tunnels_;
            for (auto& tunnel : next) tunnel.routingNoBlocking = tunnel.routingRulesActive && !enabled;
            const auto desired = makeWindowsWfpGuardDesiredState(next, {}, true);
            if (!desired || !applyDesiredLocked(*desired)) return false;
            tunnels_ = desired->tunnels;
            globalGuardEnabled_ = desired->globalGuardEnabled;
            return observeDesiredLocked(*desired);
        }
        if (enabled) {
            if (blockingInterrupted_.load(std::memory_order_acquire)) return false;
            openPolicyProven_ = false;
            openPolicyInspectionDeferred_ = false;
            lastObservedDesired_.reset();
            blockingEnabled_.store(true, std::memory_order_release);
            if (!blockingInterrupted_.load(std::memory_order_acquire)) return true;
            blockingEnabled_.store(false, std::memory_order_release);
            return false;
        }
        // A refused cleanup cannot authorize any later engine to arm again.
        blockingEnabled_ = false;
        globalGuardEnabled_ = false;
        if (openPolicyProven_ || openPolicyInspectionDeferred_) return true;
        if (!releaseOpenPolicyLocked()) return false;
        globalGuardEnabled_ = false;
        return true;
    } catch (...) { return false; }
}

void WindowsWireGuardWfpLeakGuard::deferSelectivePolicyRestoration() noexcept
{
    selectivePolicyRestorationPending_.store(true, std::memory_order_release);
}

void WindowsWireGuardWfpLeakGuard::deferBootstrapAuthorityReconciliation(const bool blocked) noexcept
{
    bootstrapAuthorityReconciliationDeferred_.store(blocked, std::memory_order_release);
    nativeApi_->deferBootstrapAuthorityReconciliation(blocked);
}

void WindowsWireGuardWfpLeakGuard::setBootstrapGlobalProtectionRequested(const bool requested) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return;
        if (!selectivePolicyRestorationPending_.load(std::memory_order_acquire) ||
            selectivePolicyStopped_.load(std::memory_order_acquire) ||
            blockingInterrupted_.load(std::memory_order_acquire)) return;
        // Intent only: setInversePolicy publishes the chosen selector/global
        // projection once, so Q->Off never opens a requested global mode.
        globalGuardEnabled_ = requested;
        blockingEnabled_.store(requested, std::memory_order_release);
    } catch (...) {}
}

bool WindowsWireGuardWfpLeakGuard::setBootstrapGlobalProtectionRequested(
    const bool requested, const bool persistent) noexcept
{
    return setBootstrapGlobalProtectionRequested(requested, persistent, !requested && !persistent);
}

bool WindowsWireGuardWfpLeakGuard::setBootstrapGlobalProtectionRequested(
    const bool requested, const bool persistent, const bool sessionOnly) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (!selectivePolicyRestorationPending_.load(std::memory_order_acquire) ||
            selectivePolicyStopped_.load(std::memory_order_acquire) ||
            blockingInterrupted_.load(std::memory_order_acquire)) return true;
        // Establish the authenticated lifetime before the selector commit,
        // including after an earlier bootstrap release could not be proven.
        // In NoBlocking the inverse projection must stay process-owned.
        if (!nativeApi_->setSessionOnlyPolicyLifetime(sessionOnly) ||
            !nativeApi_->setProtectionPersistence(persistent)) return false;
        globalGuardEnabled_ = requested;
        blockingEnabled_.store(requested, std::memory_order_release);
        return true;
    } catch (...) { return false; }
}

void WindowsWireGuardWfpLeakGuard::completeSelectivePolicyRestoration() noexcept
{
    if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return;
    selectivePolicyRestorationPending_.store(false, std::memory_order_release);
}

bool WindowsWireGuardWfpLeakGuard::deferUnconfirmedOpenPolicyInspection() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (blockingEnabled_ || ownedBlockDebtConfirmed_ ||
            selectivePolicyRestorationPending_.load(std::memory_order_acquire)) return false;
        if (!openPolicyProven_) {
            const auto debt = nativeApi_->observeOwnedBlockDebt();
            if (debt == WindowsWfpOwnedBlockObservation::Present) {
                ownedBlockDebtConfirmed_ = true;
                return false;
            }
            openPolicyProven_ = debt == WindowsWfpOwnedBlockObservation::Absent;
        }
        openPolicyInspectionDeferred_ = !openPolicyProven_;
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::openPolicyInspectionDeferred() const noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        return openPolicyInspectionDeferred_;
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::retryDeferredOpenPolicyInspection(const std::function<bool()>& release) noexcept
{
    try {
        const std::lock_guard inspectionModeLock(openInspectionModeMutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (blockingEnabled_ || !openPolicyInspectionDeferred_) return !openPolicyInspectionDeferred_;
        }
        if (!release || !release()) return false;
        const std::lock_guard<std::mutex> lock(mutex_);
        // Blocking enable uses the separate lease before this mutex. No old
        // independent sweep can race a newly selected guarded mode's commit.
        if (blockingEnabled_ || !openPolicyInspectionDeferred_) return false;
        openPolicyProven_ = true;
        ownedBlockDebtConfirmed_ = false;
        openPolicyInspectionDeferred_ = false;
        return true;
    } catch (...) { return false; }
}

void WindowsWireGuardWfpLeakGuard::interruptBlockingOpenOnly() noexcept
{
    // No mutex and no native IO: the independent emergency sweep must be able
    // to run while an already-started arm is suspended inside the native API.
    blockingInterruptionsInFlight_.fetch_add(1U, std::memory_order_acq_rel);
    blockingInterruptionEpoch_.fetch_add(1U, std::memory_order_acq_rel);
    bootstrapAuthorityReconciliationDeferred_.store(false, std::memory_order_release);
    nativeApi_->deferBootstrapAuthorityReconciliation(false);
    blockingInterrupted_.store(true, std::memory_order_release);
    selectivePolicyStopped_.store(true, std::memory_order_release);
    selectivePolicyRestorationPending_.store(false, std::memory_order_release);
    blockingEnabled_.store(false, std::memory_order_release);
    nativeApi_->interruptBlockingOpenOnly();
    blockingInterruptionsInFlight_.fetch_sub(1U, std::memory_order_release);
}

bool WindowsWireGuardWfpLeakGuard::resetBlockingInterruptionAfterCleanup() noexcept
{
    try {
        const auto stopEpoch = blockingInterruptionEpoch_.load(std::memory_order_acquire);
        if (blockingInterruptionsInFlight_.load(std::memory_order_acquire) != 0U) return false;
        // Do not wait for wrapper/inspection leases: a caller holding these
        // may depend on serialized cleanup. Only State's leaf lease waits.
        const std::unique_lock inspectionLock(openInspectionModeMutex_, std::try_to_lock);
        if (!inspectionLock.owns_lock()) return false;
        const std::unique_lock lock(mutex_, std::try_to_lock);
        if (!lock.owns_lock()) return false;
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (blockingEnabled_ || globalGuardEnabled_ || !tunnels_.empty() || !observeOpenLocked()) return false;
        if (blockingInterrupted_.load(std::memory_order_acquire)) {
            if (!nativeApi_->retireAndResetStoppedOwnerReleaseAfterCleanup()) return false;
        } else if (!nativeApi_->resetBlockingInterruptionAfterCleanup()) return false;
        if (blockingInterruptionsInFlight_.load(std::memory_order_acquire) != 0U ||
            blockingInterruptionEpoch_.load(std::memory_order_acquire) != stopEpoch) {
            // Native completion can have captured the newer Stop after this
            // wrapper captured the old one. Retain both interruption fences;
            // otherwise a later retry sees wrapper-stopped/native-reset and
            // cannot retire that stopped owner's intent.
            nativeApi_->interruptBlockingOpenOnly();
            return false;
        }
        blockingInterrupted_.store(false, std::memory_order_release);
        if (blockingInterruptionsInFlight_.load(std::memory_order_acquire) != 0U ||
            blockingInterruptionEpoch_.load(std::memory_order_acquire) != stopEpoch) {
            blockingInterrupted_.store(true, std::memory_order_release);
            nativeApi_->interruptBlockingOpenOnly();
            return false;
        }
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::blockingEnabled() const noexcept
{
    return blockingEnabled_.load(std::memory_order_acquire);
}

bool WindowsWireGuardWfpLeakGuard::beginConnectionProtection() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (blockingInterrupted_.load(std::memory_order_acquire)) return false;
        if (selectivePolicyRestorationPending_.load(std::memory_order_acquire)) return false;
        selectivePolicyStopped_.store(false, std::memory_order_release);
        if (blockingInterrupted_.load(std::memory_order_acquire)) {
            selectivePolicyStopped_.store(true, std::memory_order_release);
            return false;
        }
        if (!selectivePolicyActive()) {
            if (!dormantPolicyStaged_) return true;
            // Stop's independent sweep removes BLOCKs, not retained selector
            // PERMIT authority. Generic Normal arm must not erase that old
            // authority implicitly. Consume the explicit dormant Off/Exclude
            // only here, after cleanup/reset and durable Connect admission.
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false);
            if (!desired) {
                recordWindowsSplitPolicyResult(LocalAgentCommand::ConnectSession, 400U, LocalAgentError::Unavailable);
                return false;
            }
            openPolicyProven_ = false; openPolicyInspectionDeferred_ = false;
            lastObservedDesired_.reset();
            if (!nativeApi_->reconcileAuthorizedSelectorPolicyAtomically(*desired)) {
                recordWindowsSplitPolicyResult(LocalAgentCommand::ConnectSession, 401U, LocalAgentError::Unavailable);
                return false;
            }
            globalGuardEnabled_ = desired->globalGuardEnabled;
            if (blockingInterrupted_.load(std::memory_order_acquire)) {
                (void)nativeApi_->removeOwnedBlocksForOwnerRelease();
                recordWindowsSplitPolicyResult(LocalAgentCommand::ConnectSession, 403U, LocalAgentError::Unavailable);
                return false;
            }
            if (!observeDesiredLocked(*desired)) {
                recordWindowsSplitPolicyResult(LocalAgentCommand::ConnectSession, 402U, LocalAgentError::Unavailable);
                return false;
            }
            dormantPolicyStaged_ = false;
            return true;
        }
        const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
        if (desired && applyDesiredLocked(*desired) && observeDesiredLocked(*desired)) {
            dormantPolicyStaged_ = false;
            return true;
        }
        // This is already a durably admitted new connection. A failed native
        // publication/readback cannot restore the previous Stop authority:
        // later mode/recovery work must retry its selectors, never sweep them.
        // Every subsequent begin still performs the same native proof above.
        return false;
    } catch (...) { return false; }
}

void WindowsWireGuardWfpLeakGuard::stopConnectionProtection() noexcept
{
    bootstrapAuthorityReconciliationDeferred_.store(false, std::memory_order_release);
    nativeApi_->deferBootstrapAuthorityReconciliation(false);
    selectivePolicyStopped_.store(true, std::memory_order_release);
    selectivePolicyRestorationPending_.store(false, std::memory_order_release);
}

std::string_view WindowsWireGuardWfpLeakGuard::protectionConflictReason() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        return nativeApi_->protectionConflictReason();
    } catch (...) { return {}; }
}

bool WindowsWireGuardWfpLeakGuard::releaseFailedNormalPolicy() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        const bool terminal = selectivePolicyStopped_.load(std::memory_order_acquire) ||
            blockingInterrupted_.load(std::memory_order_acquire);
        if (!terminal && hasRoutingRules(tunnels_)) return false;
        if (terminal && (!nativeApi_->reconcileTunnelDnsProtection({}) ||
                !nativeApi_->observeTunnelDnsProtection({}) ||
                !nativeApi_->reconcileTunnelIpv6Protection({}, {}))) return false;
        if (terminal) ipv6LimitedPayloads_.clear();
        if (selectivePolicyRestorationPending_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire)) return !blockingEnabled_ && releaseBootstrapGlobalPolicyLocked();
        if (selectivePolicyActive() && !blockingInterrupted_.load(std::memory_order_acquire)) {
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
            return desired && applyDesiredLocked(*desired, false) && observeDesiredLocked(*desired);
        }
        if (!blockingEnabled_ && (openPolicyProven_ || openPolicyInspectionDeferred_)) {
            globalGuardEnabled_ = false;
            if (terminal) tunnels_.clear();
            return true;
        }
        if (!releaseOpenPolicyLocked()) return false;
        if (selectivePolicyStopped_.load(std::memory_order_acquire) || blockingInterrupted_.load(std::memory_order_acquire)) {
            // A proven terminal release may also retire old owned metadata.
            // Ordinary failure recovery never gains that selector authority.
            if (blockingEnabled_) {
                (void)nativeApi_->removeOwnedPolicy();
                if (!observeOpenLocked()) return false;
            }
            tunnels_.clear();
        }
        globalGuardEnabled_ = false;
        return true;
    } catch (...) { return false; }
}

WindowsWfpProtectionObservation WindowsWireGuardWfpLeakGuard::observeProtectionPolicy() noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::WfpObservation);
    try {
        diagnostics::DiagnosticSpan waitSpan(diagnostics::SpanPhase::WfpLockWait);
        const std::lock_guard<std::mutex> lock(mutex_);
        waitSpan.finish();
        diagnostics::DiagnosticSpan holdSpan(diagnostics::SpanPhase::WfpLockHold);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return WindowsWfpProtectionObservation::Unknown;
        if (hasRoutingRules(tunnels_) && !blockingInterrupted_.load(std::memory_order_acquire)) {
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, true);
            if (!desired || !nativeApi_->observeExactly(*desired)) return WindowsWfpProtectionObservation::Unknown;
            return desired->globalGuardEnabled ? WindowsWfpProtectionObservation::Protected
                                               : WindowsWfpProtectionObservation::OwnedOpen;
        }
        if (selectivePolicyActive() && !blockingInterrupted_.load(std::memory_order_acquire)) {
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
            if (!desired || !nativeApi_->observeExactly(*desired)) return WindowsWfpProtectionObservation::Unknown;
            return std::ranges::any_of(desired->filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block;
            }) ? WindowsWfpProtectionObservation::Protected : WindowsWfpProtectionObservation::OwnedOpen;
        }
        if (!blockingEnabled_) {
            if (openPolicyInspectionDeferred_) return WindowsWfpProtectionObservation::Unknown;
            if (openPolicyProven_) return WindowsWfpProtectionObservation::OwnedOpen;
            const auto debt = nativeApi_->observeOwnedBlockDebt();
            if (debt == WindowsWfpOwnedBlockObservation::Absent) {
                openPolicyProven_ = true;
                ownedBlockDebtConfirmed_ = false;
                return WindowsWfpProtectionObservation::OwnedOpen;
            }
            if (debt == WindowsWfpOwnedBlockObservation::Present) ownedBlockDebtConfirmed_ = true;
            return ownedBlockDebtConfirmed_
                ? WindowsWfpProtectionObservation::Protected : WindowsWfpProtectionObservation::Unknown;
        }
        const auto observed = nativeApi_->observeProtectionPolicy();
        if (observed != WindowsWfpProtectionObservation::Protected &&
            observed != WindowsWfpProtectionObservation::OwnedOpen) return observed;
        const auto retained = nativeApi_->retainedLanRoutes();
        if (!retained) return WindowsWfpProtectionObservation::Unknown;
        const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, *retained,
            observed == WindowsWfpProtectionObservation::Protected);
        return desired && nativeApi_->observeExactly(*desired) ? observed
            : WindowsWfpProtectionObservation::Unknown;
    } catch (...) { return WindowsWfpProtectionObservation::Unknown; }
}

std::optional<bool> WindowsWireGuardWfpLeakGuard::inversePolicyPresent() noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        return nativeApi_->inversePolicyPresent();
    } catch (...) { return std::nullopt; }
}

bool WindowsWireGuardWfpLeakGuard::observeInverseProtection() noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (blockingInterrupted_.load(std::memory_order_acquire)) return false;
        if (hasRoutingRules(tunnels_) && !selectivePolicyStopped_.load(std::memory_order_acquire)) {
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, true);
            return desired && observeDesiredLocked(*desired);
        }
        if (!selectivePolicyActive()) return false;
        const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
        return desired && observeDesiredLocked(*desired);
    } catch (...) { return false; }
}

bool WindowsWireGuardWfpLeakGuard::disableGlobalGuard() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        const bool terminal = selectivePolicyStopped_.load(std::memory_order_acquire) ||
            blockingInterrupted_.load(std::memory_order_acquire);
        if (!terminal && hasRoutingRules(tunnels_)) return false;
        if (terminal && (!nativeApi_->reconcileTunnelDnsProtection({}) ||
                !nativeApi_->observeTunnelDnsProtection({}) ||
                !nativeApi_->reconcileTunnelIpv6Protection({}, {}))) return false;
        if (terminal) ipv6LimitedPayloads_.clear();
        if (selectivePolicyRestorationPending_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire)) return !blockingEnabled_ && releaseBootstrapGlobalPolicyLocked();
        if (selectivePolicyActive() && !blockingInterrupted_.load(std::memory_order_acquire)) {
            if (!tunnels_.empty()) return false;
            const auto desired = makeWindowsWfpGuardDesiredState({}, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
            return desired && applyDesiredLocked(*desired, false) && observeDesiredLocked(*desired);
        }
        if (!blockingEnabled_) {
            if (openPolicyProven_ || openPolicyInspectionDeferred_) {
                if (terminal) tunnels_.clear();
                return true;
            }
            openPolicyProven_ = false;
            const bool opened = releaseOpenPolicyLocked(true, false);
            if (opened && terminal) tunnels_.clear();
            return opened;
        }
        if (!tunnels_.empty()) return false;
        if (!terminal) {
            const auto retained = nativeApi_->retainedLanRoutes();
            if (!retained || !retained->empty()) return false;
        }
        if (terminal ? !nativeApi_->disableGlobally() : !releaseOpenPolicyLocked(true, false)) return false;
        tunnels_.clear();
        globalGuardEnabled_ = false;
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardWfpLeakGuard::installLan(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
    const std::vector<WireGuardIpPrefix>& routes,
    const bool endpointTcp, const bool endpointOnly, const bool viaPrimary)
{
    if (!isValidWindowsLanRoutes(routes)) {
        return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    auto next = tunnels_;
    const auto existing = std::find_if(next.begin(), next.end(),
        [interfaceLuid](const auto& tunnel) { return tunnel.interfaceLuid == interfaceLuid; });
    WindowsWfpGuardTunnel tunnel{
        .interfaceLuid = interfaceLuid, .endpoint = endpoint,
        .lanRoutes = routes, .endpointTcp = endpointTcp, .endpointOnly = endpointOnly,
        .viaPrimary = viaPrimary};
    if (existing != next.end()) {
        if (existing->lanRoutes.empty()) {
            return false;
        }
        *existing = std::move(tunnel);
    } else {
        next.push_back(std::move(tunnel));
    }
    const auto desired = makeWindowsWfpGuardDesiredState(
        next,
        std::span<const WireGuardIpPrefix>{},
        globalGuardEnabled_);
    if (!desired || !applyDesiredLocked(*desired)) {
        return false;
    }
    if (!nativeApi_->reconcileTunnelDnsProtection(tunnelDnsProtectionTunnelsLocked(desired->tunnels))) return false;
    tunnels_ = desired->tunnels;
    globalGuardEnabled_ = desired->globalGuardEnabled;
    return true;
}

bool WindowsWireGuardWfpLeakGuard::observeLan(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
    const std::vector<WireGuardIpPrefix>& routes,
    const bool endpointTcp, const bool endpointOnly, const bool viaPrimary)
{
    if (!isValidWindowsLanRoutes(routes)) {
        return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    auto sorted = routes;
    std::sort(sorted.begin(), sorted.end(), prefixLess);
    const WindowsWfpGuardTunnel expected{
        .interfaceLuid = interfaceLuid, .endpoint = endpoint,
        .lanRoutes = std::move(sorted), .endpointTcp = endpointTcp,
        .endpointOnly = endpointOnly, .viaPrimary = viaPrimary};
    if (std::find(tunnels_.begin(), tunnels_.end(), expected) == tunnels_.end()) {
        return false;
    }
    const auto desired = makeWindowsWfpGuardDesiredState(
        tunnels_,
        std::span<const WireGuardIpPrefix>{},
        globalGuardEnabled_);
    return desired && observeDesiredLocked(*desired);
}

std::optional<std::vector<WireGuardIpPrefix>>
WindowsWireGuardWfpLeakGuard::retainedLanRoutes() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!blockingEnabled_) return std::vector<WireGuardIpPrefix>{};
        return nativeApi_->retainedLanRoutes();
    } catch (...) {
        return std::nullopt;
    }
}

bool WindowsWireGuardWfpLeakGuard::releaseLanPolicy() noexcept
{
    try {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (bootstrapAuthorityReconciliationDeferred_.load(std::memory_order_acquire)) return false;
        if (selectivePolicyRestorationPending_.load(std::memory_order_acquire) &&
            !blockingInterrupted_.load(std::memory_order_acquire)) return !blockingEnabled_ && releaseBootstrapGlobalPolicyLocked();
        if (selectivePolicyActive() && !blockingInterrupted_.load(std::memory_order_acquire)) {
            if (std::ranges::any_of(tunnels_, [](const auto& tunnel) { return !tunnel.lanRoutes.empty(); }))
                return false;
            if (!nativeApi_->releaseLanPolicy()) return false;
            const auto desired = makeWindowsWfpGuardDesiredState(tunnels_, {}, false, true, inversePrefixes_, applicationsMode_.load(std::memory_order_acquire), applications_);
            return desired && applyDesiredLocked(*desired, false) && observeDesiredLocked(*desired);
        }
        if (!blockingEnabled_) {
            if (openPolicyProven_ || openPolicyInspectionDeferred_) return true;
            openPolicyProven_ = false;
            return releaseOpenPolicyLocked(true, false);
        }
        if (std::any_of(tunnels_.begin(), tunnels_.end(),
                [](const auto& tunnel) { return !tunnel.lanRoutes.empty(); })) {
            return false;
        }
        return nativeApi_->releaseLanPolicy();
    } catch (...) {
        return false;
    }
}

} // namespace devour::agent

#endif
