#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsForeignVpnClassifier.h"

#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace devour::agent {

struct WindowsManagedAwgDiagnosticDetail;

// Route eligibility is independent of hardware type: PPP, cellular and a
// routed virtual switch can be the actual internet path. Known VPN and Devour
// driver identities are excluded before media-type checks; PPP requires the
// Windows PPPoE miniport identity. User aliases carry no identity authority.
// Owned GUID exclusion remains mandatory at the caller selecting the route.
[[nodiscard]] bool isWindowsRoutedUnderlayInterface(const MIB_IF_ROW2&) noexcept;
// Native RAS failures remain deferred until a caller rejects a required
// underlay. Optional candidate classification never publishes a start error.
[[nodiscard]] bool isWindowsRoutedUnderlayInterface(const MIB_IF_ROW2&,
    WindowsManagedAwgDiagnosticDetail* failure) noexcept;
[[nodiscard]] bool isWindowsRoutedUnderlayInterface(const MIB_IF_ROW2&,
    WindowsRasConnectionKind) noexcept;

[[nodiscard]] bool windowsLanRoutesConflictFreeAgainstAddresses(
    std::uint64_t interfaceLuid, std::span<const WireGuardIpPrefix> routes,
    std::span<const MIB_UNICASTIPADDRESS_ROW> addresses) noexcept;

inline constexpr std::size_t
    MaximumWindowsDnsSnapshotServers = 32U;

[[nodiscard]] std::optional<
    std::vector<WireGuardIpAddress>>
parseWindowsDnsServerList(std::wstring_view value) noexcept;

[[nodiscard]] std::optional<std::wstring>
formatWindowsDnsServerList(
    std::span<const WireGuardIpAddress> servers,
    WireGuardAddressFamily family) noexcept;

// GetInterfaceDnsSettings is family-scoped on Windows: flags 0 reads IPv4,
// DNS_SETTING_IPV6 reads IPv6, just as on the write path. Keep this boundary
// injectable so a combined fake cannot hide a missing family again.
using WindowsDnsFamilyReader = std::function<std::optional<WindowsWireGuardNetworkSnapshot>(
    std::uint64_t flags)>;
[[nodiscard]] std::optional<WindowsWireGuardNetworkSnapshot> readWindowsDnsSnapshotByFamily(
    const WindowsDnsFamilyReader& readFamily, bool ipv6FamilyAbsent) noexcept;

class IWindowsWireGuardLeakGuard {
public:
    [[nodiscard]] virtual bool installWireGuardStandbyTransport(std::uint64_t,
        const WireGuardEndpoint&, std::uint64_t) { return false; }
    [[nodiscard]] virtual bool supportsStandbyProbeGuard() const noexcept { return false; }
    [[nodiscard]] virtual bool installStandbyProbeGuard(std::uint64_t,
        std::span<const WireGuardIpAddress>) noexcept { return false; }
    [[nodiscard]] virtual bool observeStandbyProbeGuard(std::uint64_t) noexcept { return false; }
    [[nodiscard]] virtual bool removeStandbyProbeGuard(std::uint64_t) noexcept { return true; }
    [[nodiscard]] virtual bool blockingProtectionRequested() const noexcept { return true; }
    // Authenticated selected Hy2 profile only. Empty withdraws its ephemeral
    // direct-LAN permits; it never changes the global blocking mode.
    [[nodiscard]] virtual bool setDirectLanChoice(
        const std::optional<WireGuardEndpoint>& endpoint, bool choiceUnavailable = false)
    { (void)choiceUnavailable; return !endpoint; }
    // A managed helper owns a separate app-bound dynamic endpoint permit.
    // These paths must never synthesize the ordinary broad endpoint permit.
    [[nodiscard]] virtual bool installAgentManagedTunnel(
        std::uint64_t, const WireGuardEndpoint&) { return false; }
    [[nodiscard]] virtual bool observeAgentManagedTunnel(
        std::uint64_t, const WireGuardEndpoint&) { return false; }
    [[nodiscard]] virtual bool installAgentManagedEndpointOnly(
        std::uint64_t, const WireGuardEndpoint&) { return false; }
    [[nodiscard]] virtual bool observeAgentManagedEndpointOnly(
        std::uint64_t, const WireGuardEndpoint&) { return false; }

    [[nodiscard]] virtual bool install(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) = 0;
    [[nodiscard]] virtual bool install(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointTcp)
    { return !endpointTcp && install(interfaceLuid, endpoint); }

    // Drop one tunnel's exceptions. Narrows the policy to the tunnels that
    // remain; it never stops blocking, because the other tunnels depend on
    // that block.
    [[nodiscard]] virtual bool remove(
        std::uint64_t interfaceLuid) noexcept = 0;

    [[nodiscard]] virtual bool observe(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) = 0;
    [[nodiscard]] virtual bool setSessionIpv6Protection(std::uint64_t, bool) noexcept { return true; }
    [[nodiscard]] virtual bool observeSessionIpv6Protection() noexcept { return true; }

    [[nodiscard]] virtual bool installEndpointOnly(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint,
        bool endpointTcp = false)
    {
        (void)interfaceLuid;
        (void)endpoint;
        (void)endpointTcp;
        return false;
    }

    [[nodiscard]] virtual bool observeEndpointOnly(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint,
        bool endpointTcp = false)
    {
        (void)interfaceLuid;
        (void)endpoint;
        (void)endpointTcp;
        return false;
    }

    [[nodiscard]] virtual std::size_t
    tunnelCount() const noexcept = 0;

    // Stop blocking entirely. The only operation that leaves the machine
    // unprotected, so it is deliberately not reachable from removing a tunnel.
    [[nodiscard]] virtual bool disableGlobalGuard() noexcept = 0;

    // Independent LAN protection is fail-closed on backends without support.
    // Endpoint-only bootstrap never grants interface-wide tunnel access.
    [[nodiscard]] virtual bool installLan(
        std::uint64_t, const WireGuardEndpoint&,
        const std::vector<WireGuardIpPrefix>&, bool, bool = false, bool = false)
    { return false; }
    [[nodiscard]] virtual bool observeLan(
        std::uint64_t, const WireGuardEndpoint&,
        const std::vector<WireGuardIpPrefix>&, bool, bool = false, bool = false)
    { return false; }
    [[nodiscard]] virtual std::optional<std::vector<WireGuardIpPrefix>>
    retainedLanRoutes() noexcept { return std::nullopt; }
    // Only explicit user release after LAN cleanup. Primary VPN may remain.
    [[nodiscard]] virtual bool releaseLanPolicy() noexcept { return false; }
    // Split tunnelling: replaces the public prefixes one primary tunnel lets
    // bypass it; empty withdraws them. Backends without support refuse.
    [[nodiscard]] virtual bool setBypass(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& prefixes)
    { (void)interfaceLuid; (void)prefixes; return false; }
    [[nodiscard]] virtual bool setRoutingRules(std::uint64_t,
        const std::vector<WireGuardIpPrefix>&, const std::vector<WireGuardIpPrefix>&,
        const std::vector<WindowsRoutingRuleBlock>&, std::uint64_t, bool, bool)
    { return false; }
    [[nodiscard]] virtual bool updateRoutingRules(std::uint64_t luid,
        const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
        const std::vector<WindowsRoutingRuleBlock>& block, std::uint64_t underlay, bool lan)
    { return setRoutingRules(luid, direct, proxy, block, underlay, true, lan); }
    [[nodiscard]] virtual bool routingRulesPublicationStopped() const noexcept { return false; }
    [[nodiscard]] virtual bool retireRoutingRulesForStop(std::uint64_t) noexcept { return false; }
    [[nodiscard]] virtual bool setInversePolicy(bool enabled,
        const std::vector<WireGuardIpPrefix>& prefixes)
    { (void)enabled; (void)prefixes; return false; }

    virtual ~IWindowsWireGuardLeakGuard() = default;
};

class IWindowsIpHelperNativeApi {
public:
    [[nodiscard]] virtual std::optional<std::vector<MIB_IPFORWARD_ROW2>>
        routeSnapshot() noexcept { return std::nullopt; }
    [[nodiscard]] virtual std::optional<std::vector<MIB_UNICASTIPADDRESS_ROW>>
        unicastSnapshot(std::uint64_t) noexcept { return std::nullopt; }
    [[nodiscard]] virtual std::optional<std::vector<MIB_IPINTERFACE_ROW>>
        ipInterfaceSnapshot() noexcept { return std::nullopt; }
    [[nodiscard]] virtual bool lanRoutesConflictFree(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& routes) noexcept
    { (void)interfaceLuid; (void)routes; return false; }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> selectLanUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) noexcept
    { (void)endpoint; (void)excludedAdapterGuids; return std::nullopt; }
    [[nodiscard]] virtual bool observeLanUnderlay(const WindowsLanUnderlayRoute& route) noexcept
    { (void)route; return false; }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> selectPhysicalEndpointUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) noexcept
    { (void)endpoint; (void)excludedAdapterGuids; return std::nullopt; }
    [[nodiscard]] virtual bool observePhysicalEndpointUnderlay(
        const WindowsLanUnderlayRoute& route) noexcept
    { (void)route; return false; }
    // Split tunnelling: the best physical (hardware Ethernet/Wi-Fi) interface
    // with an IPv4 default gateway, and removal of our marked routes.
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay() noexcept
    { return std::nullopt; }
    virtual void sweepRoutesWithMetric(std::uint32_t metric) noexcept { (void)metric; }
    // The interface row itself, not one of its per-family IP interfaces. This
    // is how "has the adapter gone?" is asked, and it has to cross the same
    // injected boundary as every other IP Helper call: cleanup decides whether
    // to skip interface-scoped undo from this answer, so a test that cannot
    // control it cannot exercise the cleanup path at all.
    [[nodiscard]] virtual ULONG getIfEntry(
        MIB_IF_ROW2* row) noexcept = 0;

    [[nodiscard]] virtual ULONG getIpInterface(
        MIB_IPINTERFACE_ROW* row) noexcept = 0;

    [[nodiscard]] virtual ULONG setIpInterface(
        MIB_IPINTERFACE_ROW* row) noexcept = 0;

    [[nodiscard]] virtual ULONG createAddress(
        const MIB_UNICASTIPADDRESS_ROW* row) noexcept = 0;

    [[nodiscard]] virtual ULONG deleteAddress(
        const MIB_UNICASTIPADDRESS_ROW* row) noexcept = 0;

    [[nodiscard]] virtual ULONG getAddress(
        MIB_UNICASTIPADDRESS_ROW* row) noexcept = 0;

    [[nodiscard]] virtual ULONG createRoute(
        const MIB_IPFORWARD_ROW2* row) noexcept = 0;
    [[nodiscard]] virtual ULONG setRoute(const MIB_IPFORWARD_ROW2* row) noexcept
    { (void)row; return ERROR_NOT_SUPPORTED; }

    [[nodiscard]] virtual ULONG deleteRoute(
        const MIB_IPFORWARD_ROW2* row) noexcept = 0;

    [[nodiscard]] virtual ULONG getRoute(
        MIB_IPFORWARD_ROW2* row) noexcept = 0;

    [[nodiscard]] virtual std::optional<
        WindowsWireGuardNetworkSnapshot>
    readDns(std::uint64_t interfaceLuid) noexcept = 0;
    [[nodiscard]] virtual std::optional<WindowsWireGuardNetworkSnapshot>
    readDnsForPlan(std::uint64_t interfaceLuid, bool ipv6Absent) noexcept
    { (void)ipv6Absent; return readDns(interfaceLuid); }

    [[nodiscard]] virtual bool writeDns(
        std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkSnapshot&
            snapshot) noexcept = 0;
    [[nodiscard]] virtual bool writeDnsForPlan(std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkSnapshot& snapshot, bool ipv6Absent) noexcept
    { (void)ipv6Absent; return writeDns(interfaceLuid, snapshot); }

    virtual ~IWindowsIpHelperNativeApi() = default;
};

class WindowsSystemIpHelperNativeApi final
    : public IWindowsIpHelperNativeApi {
public:
    using ReadRoute = decltype(&GetIpForwardEntry2);
    explicit WindowsSystemIpHelperNativeApi(
        ReadRoute readRoute = &GetIpForwardEntry2) noexcept;
    [[nodiscard]] std::optional<std::vector<MIB_IPFORWARD_ROW2>>
        routeSnapshot() noexcept override;
    [[nodiscard]] std::optional<std::vector<MIB_UNICASTIPADDRESS_ROW>>
        unicastSnapshot(std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] std::optional<std::vector<MIB_IPINTERFACE_ROW>>
        ipInterfaceSnapshot() noexcept override;
    [[nodiscard]] bool lanRoutesConflictFree(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& routes) noexcept override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectLanUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) noexcept override;
    [[nodiscard]] bool observeLanUnderlay(const WindowsLanUnderlayRoute& route) noexcept override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectPhysicalEndpointUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) noexcept override;
    [[nodiscard]] bool observePhysicalEndpointUnderlay(
        const WindowsLanUnderlayRoute& route) noexcept override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay() noexcept override;
    void sweepRoutesWithMetric(std::uint32_t metric) noexcept override;
    [[nodiscard]] ULONG getIfEntry(
        MIB_IF_ROW2* row) noexcept override;

    [[nodiscard]] ULONG getIpInterface(
        MIB_IPINTERFACE_ROW* row) noexcept override;

    [[nodiscard]] ULONG setIpInterface(
        MIB_IPINTERFACE_ROW* row) noexcept override;

    [[nodiscard]] ULONG createAddress(
        const MIB_UNICASTIPADDRESS_ROW* row) noexcept override;

    [[nodiscard]] ULONG deleteAddress(
        const MIB_UNICASTIPADDRESS_ROW* row) noexcept override;

    [[nodiscard]] ULONG getAddress(
        MIB_UNICASTIPADDRESS_ROW* row) noexcept override;

    [[nodiscard]] ULONG createRoute(
        const MIB_IPFORWARD_ROW2* row) noexcept override;
    [[nodiscard]] ULONG setRoute(const MIB_IPFORWARD_ROW2* row) noexcept override;

    [[nodiscard]] ULONG deleteRoute(
        const MIB_IPFORWARD_ROW2* row) noexcept override;

    [[nodiscard]] ULONG getRoute(
        MIB_IPFORWARD_ROW2* row) noexcept override;

    [[nodiscard]] std::optional<
        WindowsWireGuardNetworkSnapshot>
    readDns(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] std::optional<WindowsWireGuardNetworkSnapshot>
    readDnsForPlan(std::uint64_t interfaceLuid, bool ipv6Absent) noexcept override;

    [[nodiscard]] bool writeDns(
        std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkSnapshot&
            snapshot) noexcept override;
    [[nodiscard]] bool writeDnsForPlan(std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkSnapshot& snapshot, bool ipv6Absent) noexcept override;

private:
    ReadRoute readRoute_;
};

// A missing address alone is never evidence that IPv6 is disabled. Require
// the same living GUID/LUID, a working IPv4 family, a NotFound IPv6 family and
// a complete independent family table without an IPv6 row for that LUID.
// A required proof propagates its first decisive native failure. Optional
// family selection keeps provisional errors isolated from the outer operation.
[[nodiscard]] bool windowsIpv6FamilyAbsent(std::uint64_t interfaceLuid,
    const std::array<std::uint8_t, 16U>& expectedGuid,
    IWindowsIpHelperNativeApi& native, bool requireAbsence = false) noexcept;
[[nodiscard]] bool windowsIpv6FamilyAbsent(std::uint64_t interfaceLuid,
    const std::array<std::uint8_t, 16U>& expectedGuid, bool requireAbsence = false) noexcept;

// Identity of the current default routes: zero when the machine has none, one
// when they cannot be read. Used only to notice that the network changed.
[[nodiscard]] std::uint64_t windowsDefaultRouteIdentity() noexcept;

class WindowsWireGuardIpHelperApi final
    : public IWindowsWireGuardNetworkApi {
public:
    void beginPlanObservation(std::uint64_t interfaceLuid) noexcept override;
    void endPlanObservation(std::uint64_t interfaceLuid) noexcept override;
    // Service-start cleanup of exact receipts. A successful sweep is final for
    // this instance because later receipts belong to live sessions.
    [[nodiscard]] bool recoverJournaledBypassRoutes() noexcept;
    [[nodiscard]] bool startupBypassRouteRecoveryComplete() const noexcept;
    [[nodiscard]] bool installUserspaceLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint, bool endpointOnly) override;
    [[nodiscard]] bool configureSessionIpv6Protection(std::uint64_t,
        const WindowsWireGuardNetworkPlan&) noexcept override;
    [[nodiscard]] bool observeUserspaceLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint, bool endpointOnly) override;
    [[nodiscard]] bool registerAgentManagedEndpoint(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool lanRoutesConflictFree(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& routes) override;
    [[nodiscard]] bool installLanLeakGuard(std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkPlan& plan) override;
    [[nodiscard]] bool installEndpointOnlyLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        bool endpointTcp = false) override;
    [[nodiscard]] bool installStandbyTransportGuard(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, std::uint64_t underlayLuid) override;
    [[nodiscard]] bool supportsStandbyProbeGuard() const noexcept override
    { return leakGuard_->supportsStandbyProbeGuard(); }
    [[nodiscard]] bool installStandbyProbeGuard(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, std::uint64_t underlayLuid,
        std::span<const WireGuardIpAddress> dnsServers) override;
    [[nodiscard]] bool removeStandbyProbeGuard(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] bool observeEndpointOnlyLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        bool endpointTcp = false) override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectLanUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;
    [[nodiscard]] WindowsLanUnderlayCreateResult addLanUnderlayRoute(const WindowsLanUnderlayRoute& route) override;
    [[nodiscard]] bool removeLanUnderlayRoute(const WindowsLanUnderlayRoute& route) noexcept override;
    [[nodiscard]] bool observeLanUnderlayRoute(const WindowsLanUnderlayRoute& route) override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectPhysicalEndpointUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;
    [[nodiscard]] WindowsLanUnderlayCreateResult addPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) override;
    [[nodiscard]] bool removePhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) noexcept override;
    [[nodiscard]] bool observePhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay() override;
    [[nodiscard]] WindowsLanUnderlayCreateResult addBypassRoute(const WindowsBypassRoute& route) override;
    [[nodiscard]] bool removeBypassRoute(const WindowsBypassRoute& route) noexcept override;
    [[nodiscard]] bool observeBypassRoute(const WindowsBypassRoute& route) override;
    [[nodiscard]] bool addRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>&) override;
    [[nodiscard]] bool observeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>&) override;
    [[nodiscard]] bool removeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>&) override;
    [[nodiscard]] bool setRoutingRules(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
        const std::vector<WindowsRoutingRuleBlock>& block, std::uint64_t underlayLuid, bool active,
        bool lanAccess = false) override;
    [[nodiscard]] bool updateRoutingRules(std::uint64_t,
        const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
        const std::vector<WindowsRoutingRuleBlock>& block, std::uint64_t underlayLuid, bool lanAccess) override;
    [[nodiscard]] bool routingRulesPublicationStopped() const noexcept override;
    [[nodiscard]] bool retireRoutingRulesForStop(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] bool observeRoutingRoutePreference(std::uint64_t interfaceLuid,
        std::span<const WireGuardIpPrefix> routes) override;
    [[nodiscard]] bool observeStagedRoutingPayload(std::uint64_t, const WindowsWireGuardNetworkPlan&) override;
    [[nodiscard]] bool setBypassPermits(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& prefixes) override;
    void sweepBypassRoutes() noexcept override;
    [[nodiscard]] bool setInversePolicy(bool enabled,
        const std::vector<WireGuardIpPrefix>& prefixes) override;
    WindowsWireGuardIpHelperApi(
        std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
        std::shared_ptr<IWindowsIpHelperNativeApi> nativeApi,
        std::shared_ptr<IWindowsBypassRouteJournal> bypassJournal = {});

    [[nodiscard]] std::optional<bool> interfaceExists(
        std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] bool installLeakGuard(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool installLeakGuard(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointTcp) override;

    [[nodiscard]] bool setDirectLanChoice(const std::optional<WireGuardEndpoint>& endpoint) override;

    [[nodiscard]] bool removeLeakGuard(
        std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] bool releaseGlobalGuard() noexcept override;

    [[nodiscard]] std::optional<
        WindowsWireGuardNetworkSnapshot>
    capture(std::uint64_t interfaceLuid) override;

    [[nodiscard]] bool addAddress(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address) override;
    [[nodiscard]] bool addStandbyProbeAddress(std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address) override;
    [[nodiscard]] bool standbyProbeRouteSafe(std::uint64_t interfaceLuid,
        WireGuardAddressFamily family) override;
    [[nodiscard]] bool standbyProbeActiveRoutesPreferred(std::uint64_t activeLuid,
        std::uint64_t probeLuid, const std::vector<WireGuardIpPrefix>& routes) override;
    [[nodiscard]] WindowsOwnedRouteCreateResult createOwnedStandbyProbeRoute(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool finalizeOwnedStandbyProbeRoute(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool removeOwnedStandbyProbeRoute(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) noexcept override;
    [[nodiscard]] bool observePromotingStandbyProbe(std::uint64_t,
        const WindowsWireGuardNetworkPlan&, const WindowsRouteInterfaceGuid&) override;

    [[nodiscard]] bool claimAddress(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address) override;
    [[nodiscard]] bool claimUserspaceAddress(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& address) override;

    [[nodiscard]] bool removeAddress(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address) noexcept override;

    [[nodiscard]] bool setMtu(
        std::uint64_t interfaceLuid,
        WireGuardAddressFamily family,
        std::uint32_t mtu) override;

    [[nodiscard]] bool restoreMtu(
        std::uint64_t interfaceLuid,
        WireGuardAddressFamily family,
        std::optional<std::uint32_t> mtu) noexcept override;

    [[nodiscard]] bool addRoute(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& route) override;

    [[nodiscard]] WindowsOwnedRouteCreateResult createOwnedRoute(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool finalizeOwnedRoute(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool removeOwnedRoute(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) noexcept override;

    [[nodiscard]] WindowsLanUnderlayCreateResult createOwnedPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool finalizeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool canBorrowPermanentPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> existingPermanentPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) override;
    [[nodiscard]] bool removeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) noexcept override;
    [[nodiscard]] bool physicalEndpointRouteAbsent(const WindowsLanUnderlayRoute& route) noexcept override;
    [[nodiscard]] std::optional<WindowsRouteInterfaceGuid> routeInterfaceGuid(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] std::optional<bool> ownedRouteInterfaceExists(std::uint64_t interfaceLuid, const WindowsRouteInterfaceGuid& guid) noexcept override;

    [[nodiscard]] bool removeRoute(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& route) noexcept override;

    [[nodiscard]] bool addLanRoute(std::uint64_t luid, const WireGuardIpPrefix& route,
        const std::optional<WireGuardIpAddress>& gateway) override;
    [[nodiscard]] bool removeLanRoute(std::uint64_t luid, const WireGuardIpPrefix& route,
        const std::optional<WireGuardIpAddress>& gateway) noexcept override;

    [[nodiscard]] bool setDns(
        std::uint64_t interfaceLuid,
        std::span<const WireGuardIpAddress> servers) override;

    [[nodiscard]] bool restoreDns(
        std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkSnapshot&
            snapshot) noexcept override;

    [[nodiscard]] bool observe(
        std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkPlan& expected) override;

private:
    // `tolerateMissingInterface` makes an absent IP interface a success
    // instead of a failure. Only restores may pass it: there is nothing to put
    // back on an interface that is gone, whereas a configure that cannot find
    // its interface has genuinely failed.
    [[nodiscard]] bool writeMtu(
        std::uint64_t interfaceLuid,
        WireGuardAddressFamily family,
        std::uint32_t mtu,
        bool tolerateMissingInterface = false) noexcept;

    // The interface has an IPv4 stack but no IPv6 one: IPv6 is switched off
    // on this computer (Tcpip6 DisabledComponents) or unbound from the
    // adapter. Nothing can travel over IPv6 there, so every IPv6 step of the
    // tunnel (MTU, address, ::/0 route) has nothing to do; the WFP guard still
    // blocks IPv6 outside the tunnel.
    [[nodiscard]] bool ipv6Absent(std::uint64_t interfaceLuid, bool requireAbsence = false) noexcept;
    [[nodiscard]] bool removeOwnedBypassRoute(const WindowsBypassRouteReceipt&) noexcept;
    [[nodiscard]] WindowsLanUnderlayCreateResult createReceiptedBypassRoutes(
        std::span<const WindowsBypassRoute>, const WindowsRouteInterfaceGuid&,
        std::vector<WindowsBypassRouteReceipt>&, bool requireActiveInterface);
    [[nodiscard]] bool retireBypassRoutesLocked(std::span<const WindowsBypassRoute>, bool all = false);
    [[nodiscard]] bool observeInternal(std::uint64_t, const WindowsWireGuardNetworkPlan&, bool requireRouteSafety);
    // An unchanged default route is confirmed in the log once a minute.
    struct RoutePresenceReport {
        std::uint64_t interfaceLuid{0U};
        WireGuardIpPrefix route;
        std::uint64_t interfaceIndex{0U};
        std::uint64_t generation{0U};
        std::uint64_t roleGeneration{0U};
        std::chrono::steady_clock::time_point reportedAt{};
    };
    [[nodiscard]] bool routePresenceReportDue(RoutePresenceReport report, bool present) noexcept;
    [[nodiscard]] bool userspacePayloadRoutesPreferred(std::uint64_t,
        const WindowsWireGuardNetworkPlan&, bool ipv6Absent, std::uint64_t& failureDetail);
    [[nodiscard]] bool ownedUserspaceLocalRoute(const MIB_IPFORWARD_ROW2&,
        const WireGuardIpPrefix&, std::optional<std::uint64_t> exactLease = {});
    [[nodiscard]] WindowsOwnedRouteCreateResult createOwnedRouteWithMetric(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&, std::uint32_t);
    [[nodiscard]] bool finalizeOwnedRouteWithMetric(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&, std::uint32_t);
    [[nodiscard]] bool removeOwnedRouteWithMetric(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&, std::uint32_t) noexcept;

    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard_;
    std::shared_ptr<IWindowsIpHelperNativeApi> nativeApi_;
    mutable std::mutex managedEndpointMutex_;
    // Rebuilt only after the private helper identity is revalidated. Durable
    // cleanup removes by LUID even when this process has no registration.
    std::unordered_map<std::uint64_t, WireGuardEndpoint> managedEndpoints_;
    // Current guard leases are the only authority for transport host-route
    // exceptions. Arbitrary public /32 or /128 rows never grant a bypass.
    std::unordered_map<std::uint64_t, WireGuardEndpoint> userspaceEndpoints_;
    std::unordered_map<std::uint64_t, std::vector<WireGuardIpPrefix>> bypassPrefixes_;
    struct PlanFamilyObservation {
        std::size_t depth{0U};
        std::optional<bool> ipv6Absent;
        std::array<std::uint8_t, 16U> interfaceGuid{};
    };
    std::mutex familyObservationMutex_;
    std::unordered_map<std::uint64_t, PlanFamilyObservation> familyObservations_;
    std::mutex routePresenceMutex_;
    std::vector<RoutePresenceReport> routePresenceReports_;
    std::mutex bypassMutex_;
    std::shared_ptr<IWindowsBypassRouteJournal> bypassJournal_;
    std::atomic<bool> bypassRecoveryReady_{false};
};

} // namespace devour::agent

#endif
