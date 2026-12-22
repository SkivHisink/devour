#pragma once

#ifdef _WIN32

#include "agent/SplitTunnelPolicyStore.h"
#include "agent/WireGuardConfiguration.h"
#include "agent/windows/WindowsWireGuardNtAdapter.h"
#include "agent/windows/WindowsRouteDiagnostics.h"
#include "agent/windows/WindowsInverseDns.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

namespace devour::agent {

class WindowsWireGuardRoutingRules;

[[nodiscard]] bool isValidWindowsLanUnderlayRoute(const WindowsLanUnderlayRoute& route) noexcept;
[[nodiscard]] bool isValidWindowsPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route) noexcept;
[[nodiscard]] bool isValidWindowsLanGateway(std::span<const WireGuardIpPrefix> addresses,
    const WireGuardIpAddress& gateway) noexcept;
enum class WindowsLanUnderlayCreateResult { Created, AlreadyExists, Failure };
enum class WindowsOwnedRouteCreateResult { Created, AlreadyExists, NotApplicable, Failure };
// Pending is durable intent only. It never authorizes deletion after a crash.
enum class WindowsOwnedRouteReceipt : std::uint8_t { Pending, Created, Unowned, LegacyUnowned };
inline constexpr std::uint32_t WindowsOwnedRouteUnpublishedLifetimeSeconds = 30U;
using WindowsRouteInterfaceGuid = std::array<std::uint8_t, 16U>;

// Split tunnelling (exclude): one public prefix routed over the physical
// network. The metric is a route preference, never ownership proof. Only a
// positive creation receipt authorizes exact undo by the current process.
inline constexpr std::uint32_t WindowsBypassRouteMetric = 0x5253U;

struct WindowsBypassRoute {
    std::uint64_t interfaceLuid{0U};
    WireGuardIpPrefix prefix;
    WireGuardIpAddress nextHop;
    std::uint32_t metric{WindowsBypassRouteMetric};
    [[nodiscard]] bool operator==(const WindowsBypassRoute&) const noexcept = default;
};

[[nodiscard]] inline auto windowsBypassRouteIdentity(const WindowsBypassRoute& route)
{
    return std::tie(route.interfaceLuid, route.prefix.address.bytes, route.prefix.prefixLength,
        route.nextHop.bytes, route.metric);
}

// A receipt is granted only after CreateIpForwardEntry2 reports success.
// The protected journal binds the public route tuple to its interface GUID;
// a metric, a matching row, or a recycled LUID alone grants no ownership.
struct WindowsBypassRouteReceipt {
    WindowsBypassRoute route;
    std::array<std::uint8_t, 16U> interfaceGuid{};
    [[nodiscard]] bool operator==(const WindowsBypassRouteReceipt&) const noexcept = default;
};
inline constexpr std::size_t MaximumWindowsBypassRoutes = 32768U;
inline constexpr std::size_t MaximumWindowsLegacyBypassRoutes = 64U;
inline constexpr std::size_t MaximumWindowsRoutingRuleHosts = 512U;
inline constexpr std::size_t MaximumWindowsRoutingRuleStagedHosts = 2U * MaximumWindowsRoutingRuleHosts + 16U;
inline constexpr std::size_t MaximumWindowsWfpRoutingPrefixesPerFamily = 16'384U;
struct WindowsRoutingRuleBlock {
    WireGuardIpPrefix prefix;
    RoutingRuleNetwork network{RoutingRuleNetwork::Any};
    bool fallback{false};
    [[nodiscard]] bool operator==(const WindowsRoutingRuleBlock&) const noexcept = default;
};

inline constexpr std::size_t MaximumWindowsRoutingRulePayloadRoutes =
    MaximumWireGuardAllowedNetworks + MaximumWindowsRoutingRuleStagedHosts;
class IWindowsBypassRouteJournal {
public:
    [[nodiscard]] virtual std::optional<std::vector<WindowsBypassRouteReceipt>> load() = 0;
    [[nodiscard]] virtual bool replace(const std::vector<WindowsBypassRouteReceipt>& expected,
        const std::vector<WindowsBypassRouteReceipt>& desired) = 0;
    virtual ~IWindowsBypassRouteJournal() = default;
};

enum class WindowsWireGuardNetworkPlanRole : std::uint8_t {
    Active = 0U,
    Standby = 1U,
    SuspendedActive = 2U,
    UserspaceEndpoint = 3U,
    // Explicitly bound diagnostic traffic only. Host addresses are excluded
    // from automatic source selection and default rows have a losing metric.
    ProbeStandby = 4U,
};

inline constexpr std::uint32_t WindowsStandbyProbeRouteMetric = 60000U;

// Managed Hy2 excludeLan uses a bounded canonical CIDR complement. The typed
// WireGuard/AWG configuration and every non-userspace plan retain their cap.
inline constexpr std::size_t MaximumWindowsUserspacePayloadRoutes = 96U;
inline constexpr std::size_t MaximumWindowsInverseRoutes = 1024U;

struct WindowsWireGuardNetworkPlan {
    std::vector<WireGuardIpPrefix> interfaceAddresses;
    std::vector<WireGuardIpAddress> dnsServers;
    std::uint16_t mtu{0U};
    WireGuardEndpoint endpoint;
    std::vector<WireGuardIpPrefix> routes;
    // Selected destinations only. DNS is supplied by the suffix DNS proxy,
    // never installed as this adapter's system-wide resolver preference.
    bool inverseMode{false};
    bool lanOnly{false};
    bool endpointTcp{false};
    // Bootstrap leg owns only the exact direct-underlay endpoint host route;
    // it must never alter a physical interface's addresses, DNS or MTU.
    bool endpointOnly{false};
    std::optional<WindowsLanUnderlayRoute> underlayRoute;
    std::optional<WireGuardIpAddress> lanGateway;
    bool viaPrimary{false};
    WindowsWireGuardNetworkPlanRole role{
        WindowsWireGuardNetworkPlanRole::Active};
    std::optional<WindowsLanUnderlayRoute> physicalHostRoute;
    // Only the synthetic lease owns the host row/transport endpoint permit.
    std::optional<std::uint64_t> userspaceEndpointLease;
    // The authenticated base precedes any DNS-learned tunnel host routes.
    // Zero identifies a plan without the routing-rule extension.
    std::uint8_t routingBaseRouteCount{0U};
    [[nodiscard]] std::span<const WireGuardIpPrefix> baseRoutes() const noexcept
    {
        const std::span<const WireGuardIpPrefix> view(routes);
        return routingBaseRouteCount ? view.first(routingBaseRouteCount) : view;
    }

    [[nodiscard]] bool operator==(
        const WindowsWireGuardNetworkPlan&) const noexcept = default;
};

[[nodiscard]] constexpr std::size_t windowsWireGuardPayloadRouteLimit(
    const bool inverseMode, const bool userspace, const std::uint8_t routingBaseRouteCount = 0U) noexcept
{
    if (inverseMode) return MaximumWindowsInverseRoutes;
    if (userspace) return MaximumWindowsUserspacePayloadRoutes;
    if (routingBaseRouteCount) return routingBaseRouteCount + MaximumWindowsRoutingRuleStagedHosts;
    return MaximumWireGuardAllowedNetworks;
}

[[nodiscard]] bool windowsWireGuardRoutingRuleRoutesValid(const WindowsWireGuardNetworkPlan& plan) noexcept;

struct WindowsWireGuardNetworkSnapshot {
    std::optional<std::uint32_t> ipv4Mtu;
    std::optional<std::uint32_t> ipv6Mtu;
    std::vector<WireGuardIpAddress> dnsServers;
    std::vector<WireGuardIpAddress> profileDnsServers;

    [[nodiscard]] bool operator==(
        const WindowsWireGuardNetworkSnapshot&) const noexcept = default;
};

[[nodiscard]] WindowsWireGuardNetworkPlan
makeWindowsWireGuardNetworkPlan(
    const WireGuardConfiguration& configuration);

[[nodiscard]] WindowsWireGuardNetworkPlan makeWindowsWireGuardProbeStandbyPlan(
    const WireGuardConfiguration& configuration);
void restrictWindowsWireGuardProbeFamilies(WindowsWireGuardNetworkPlan& plan,
    std::span<const WireGuardIpPrefix> admittedAddresses) noexcept;

class IWindowsWireGuardNetworkApi {
public:
    [[nodiscard]] virtual std::optional<WindowsRouteInterfaceGuid> routeInterfaceGuid(std::uint64_t) noexcept { return std::nullopt; }
    [[nodiscard]] virtual std::optional<bool> ownedRouteInterfaceExists(std::uint64_t, const WindowsRouteInterfaceGuid&) noexcept { return std::nullopt; }
    // Bound one IPv6-family decision to a complete configure/observe plan.
    // Unscoped callers still obtain fresh identity-checked observations.
    virtual void beginPlanObservation(std::uint64_t interfaceLuid) noexcept { (void)interfaceLuid; }
    virtual void endPlanObservation(std::uint64_t interfaceLuid) noexcept { (void)interfaceLuid; }
    [[nodiscard]] virtual bool installUserspaceLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint, bool endpointOnly)
    { (void)interfaceLuid; (void)endpoint; (void)endpointOnly; return false; }
    [[nodiscard]] virtual bool observeUserspaceLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint, bool endpointOnly)
    { (void)interfaceLuid; (void)endpoint; (void)endpointOnly; return false; }

    [[nodiscard]] virtual bool registerAgentManagedEndpoint(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
    { (void)interfaceLuid; (void)endpoint; return false; }

    // `false` is a positive observation that the interface disappeared;
    // `nullopt` is an observation failure and must remain fail-closed.
    [[nodiscard]] virtual std::optional<bool> interfaceExists(
        std::uint64_t interfaceLuid) noexcept = 0;

    // Installs a fail-closed guard and its one endpoint exemption atomically.
    [[nodiscard]] virtual bool installLeakGuard(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) = 0;
    [[nodiscard]] virtual bool installLeakGuard(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointTcp)
    { return !endpointTcp && installLeakGuard(interfaceLuid, endpoint); }
    [[nodiscard]] virtual bool configureSessionIpv6Protection(std::uint64_t,
        const WindowsWireGuardNetworkPlan&) noexcept { return true; }

    // Only active authenticated LAN profiles grant an exception. A backend
    // without this facility must refuse LAN, while clearing remains safe.
    [[nodiscard]] virtual bool setDirectLanChoice(const std::optional<WireGuardEndpoint>& endpoint)
    { return !endpoint; }

    [[nodiscard]] virtual bool removeLeakGuard(
        std::uint64_t interfaceLuid) noexcept = 0;

    [[nodiscard]] virtual bool installLanLeakGuard(std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkPlan& plan)
    { (void)interfaceLuid; (void)plan; return false; }
    [[nodiscard]] virtual bool installEndpointOnlyLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        bool endpointTcp = false)
    { (void)interfaceLuid; (void)endpoint; (void)endpointTcp; return false; }
    [[nodiscard]] virtual bool observeEndpointOnlyLeakGuard(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        bool endpointTcp = false)
    { (void)interfaceLuid; (void)endpoint; (void)endpointTcp; return false; }
    [[nodiscard]] virtual bool installStandbyTransportGuard(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, std::uint64_t underlayLuid)
    { (void)underlayLuid; return installEndpointOnlyLeakGuard(interfaceLuid, endpoint); }
    [[nodiscard]] virtual bool supportsStandbyProbeGuard() const noexcept { return false; }
    [[nodiscard]] virtual bool installStandbyProbeGuard(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, std::uint64_t underlayLuid,
        std::span<const WireGuardIpAddress> dnsServers)
    { (void)dnsServers; return installStandbyTransportGuard(interfaceLuid, endpoint, underlayLuid); }
    [[nodiscard]] virtual bool removeStandbyProbeGuard(std::uint64_t) noexcept { return true; }
    [[nodiscard]] virtual bool lanRoutesConflictFree(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& routes)
    { (void)interfaceLuid; (void)routes; return false; }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> selectLanUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
    { (void)endpoint; (void)excludedAdapterGuids; return std::nullopt; }
    [[nodiscard]] virtual WindowsLanUnderlayCreateResult addLanUnderlayRoute(const WindowsLanUnderlayRoute& route)
    { (void)route; return WindowsLanUnderlayCreateResult::Failure; }
    [[nodiscard]] virtual bool removeLanUnderlayRoute(const WindowsLanUnderlayRoute& route) noexcept
    { (void)route; return false; }
    [[nodiscard]] virtual bool observeLanUnderlayRoute(const WindowsLanUnderlayRoute& route)
    { (void)route; return false; }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> selectPhysicalEndpointUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
    { (void)endpoint; (void)excludedAdapterGuids; return std::nullopt; }
    [[nodiscard]] virtual WindowsLanUnderlayCreateResult addPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route)
    { (void)route; return WindowsLanUnderlayCreateResult::Failure; }
    [[nodiscard]] virtual WindowsLanUnderlayCreateResult createOwnedPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute&, const WindowsRouteInterfaceGuid&) { return WindowsLanUnderlayCreateResult::Failure; }
    [[nodiscard]] virtual bool finalizeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute&, const WindowsRouteInterfaceGuid&) { return false; }
    // Read-only use of a pre-existing permanent row never transfers ownership.
    [[nodiscard]] virtual bool canBorrowPermanentPhysicalEndpointRoute(const WindowsLanUnderlayRoute&, const WindowsRouteInterfaceGuid&) { return false; }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> existingPermanentPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid)
    { return canBorrowPermanentPhysicalEndpointRoute(route, guid) ? std::optional{route} : std::nullopt; }
    [[nodiscard]] virtual bool removeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute&, const WindowsRouteInterfaceGuid&) noexcept { return false; }
    [[nodiscard]] virtual bool physicalEndpointRouteAbsent(const WindowsLanUnderlayRoute&) noexcept { return false; }
    [[nodiscard]] virtual bool removePhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) noexcept
    { (void)route; return false; }
    [[nodiscard]] virtual bool observePhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route)
    { (void)route; return false; }

    // Explicit user-authorized teardown, never part of tunnel cleanup.
    [[nodiscard]] virtual bool releaseGlobalGuard() noexcept
    {
        return false;
    }

    // Split tunnelling (exclude). Defaults refuse: a backend without support
    // keeps every prefix inside the tunnel.
    // The physical interface and gateway bypassed prefixes leave by.
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay()
    { return std::nullopt; }
    [[nodiscard]] virtual WindowsLanUnderlayCreateResult addBypassRoute(const WindowsBypassRoute& route)
    { (void)route; return WindowsLanUnderlayCreateResult::Failure; }
    [[nodiscard]] virtual bool removeBypassRoute(const WindowsBypassRoute& route) noexcept
    { (void)route; return false; }
    [[nodiscard]] virtual bool observeBypassRoute(const WindowsBypassRoute& route)
    { (void)route; return false; }
    [[nodiscard]] virtual bool addRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& rows)
    { return rows.empty(); }
    [[nodiscard]] virtual bool observeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& rows)
    { return rows.empty(); }
    [[nodiscard]] virtual bool removeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& rows)
    { return rows.empty(); }
    [[nodiscard]] virtual bool setRoutingRules(std::uint64_t, const std::vector<WireGuardIpPrefix>&,
        const std::vector<WireGuardIpPrefix>&, const std::vector<WindowsRoutingRuleBlock>&, std::uint64_t, bool, bool = false)
    { return false; }
    [[nodiscard]] virtual bool routingRulesPublicationStopped() const noexcept { return false; }
    [[nodiscard]] virtual bool updateRoutingRules(std::uint64_t luid,
        const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
        const std::vector<WindowsRoutingRuleBlock>& block, std::uint64_t underlay, bool lan)
    { return setRoutingRules(luid, direct, proxy, block, underlay, true, lan); }
    [[nodiscard]] virtual bool retireRoutingRulesForStop(std::uint64_t) noexcept { return false; }
    [[nodiscard]] virtual bool observeStagedRoutingPayload(std::uint64_t luid, const WindowsWireGuardNetworkPlan& plan)
    { return observe(luid, plan); }
    [[nodiscard]] virtual bool observeRoutingRoutePreference(std::uint64_t,
        std::span<const WireGuardIpPrefix>) { return true; }
    // WFP permits for the prefixes on one primary tunnel; empty withdraws them.
    [[nodiscard]] virtual bool setBypassPermits(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& prefixes)
    { (void)interfaceLuid; (void)prefixes; return false; }
    // Legacy no-op: metric-only rows have no durable ownership proof.
    virtual void sweepBypassRoutes() noexcept {}
    [[nodiscard]] virtual bool setInversePolicy(bool enabled,
        const std::vector<WireGuardIpPrefix>& prefixes)
    { (void)enabled; (void)prefixes; return false; }

    [[nodiscard]] virtual std::optional<
        WindowsWireGuardNetworkSnapshot>
    capture(std::uint64_t interfaceLuid) = 0;

    [[nodiscard]] virtual bool addAddress(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address) = 0;

    [[nodiscard]] virtual bool addStandbyProbeAddress(std::uint64_t,
        const WireGuardIpPrefix&) { return false; }
    [[nodiscard]] virtual bool standbyProbeRouteSafe(std::uint64_t,
        WireGuardAddressFamily) { return false; }
    // Full-capture diagnostic rows require an already observed active route
    // for every exact prefix with a strictly better combined route/interface
    // metric. A physical /0 cannot safely outrank a diagnostic /1 or /32.
    [[nodiscard]] virtual bool standbyProbeActiveRoutesPreferred(std::uint64_t,
        std::uint64_t, const std::vector<WireGuardIpPrefix>&) { return false; }
    [[nodiscard]] virtual WindowsOwnedRouteCreateResult createOwnedStandbyProbeRoute(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&)
    { return WindowsOwnedRouteCreateResult::Failure; }
    [[nodiscard]] virtual bool finalizeOwnedStandbyProbeRoute(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&) { return false; }
    [[nodiscard]] virtual bool removeOwnedStandbyProbeRoute(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&) noexcept { return false; }
    [[nodiscard]] virtual bool observePromotingStandbyProbe(std::uint64_t,
        const WindowsWireGuardNetworkPlan&, const WindowsRouteInterfaceGuid&) { return false; }

    // Claims an exact address already configured by a tightly controlled
    // userspace engine. The default refuses: only APIs that can positively
    // observe the same LUID/address/prefix may allow journaled teardown.
    [[nodiscard]] virtual bool claimAddress(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address)
    {
        (void)interfaceLuid;
        (void)address;
        return false;
    }

    // Promotion of an engine-assigned TUN must positively observe every exact
    // address, prefix and preferred DAD state, including IPv6.
    [[nodiscard]] virtual bool claimUserspaceAddress(
        std::uint64_t interfaceLuid, const WireGuardIpPrefix& address)
    { (void)interfaceLuid; (void)address; return false; }

    [[nodiscard]] virtual bool removeAddress(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& address) noexcept = 0;

    [[nodiscard]] virtual bool setMtu(
        std::uint64_t interfaceLuid,
        WireGuardAddressFamily family,
        std::uint32_t mtu) = 0;

    [[nodiscard]] virtual bool restoreMtu(
        std::uint64_t interfaceLuid,
        WireGuardAddressFamily family,
        std::optional<std::uint32_t> mtu) noexcept = 0;

    [[nodiscard]] virtual bool addRoute(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& route) = 0;

    [[nodiscard]] virtual WindowsOwnedRouteCreateResult createOwnedRoute(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&)
    { return WindowsOwnedRouteCreateResult::Failure; }
    [[nodiscard]] virtual bool finalizeOwnedRoute(std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&) { return false; }
    // Called only with a durable Created receipt; revalidate the exact row.
    [[nodiscard]] virtual bool removeOwnedRoute(
        std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&) noexcept { return false; }

    [[nodiscard]] virtual bool removeRoute(
        std::uint64_t interfaceLuid,
        const WireGuardIpPrefix& route) noexcept = 0;

    [[nodiscard]] virtual bool addLanRoute(std::uint64_t luid, const WireGuardIpPrefix& route,
        const std::optional<WireGuardIpAddress>& gateway)
    { return !gateway && addRoute(luid, route); }
    [[nodiscard]] virtual bool removeLanRoute(std::uint64_t luid, const WireGuardIpPrefix& route,
        const std::optional<WireGuardIpAddress>& gateway) noexcept
    { return !gateway && removeRoute(luid, route); }

    [[nodiscard]] virtual bool setDns(
        std::uint64_t interfaceLuid,
        std::span<const WireGuardIpAddress> servers) = 0;

    [[nodiscard]] virtual bool restoreDns(
        std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkSnapshot&
            snapshot) noexcept = 0;

    [[nodiscard]] virtual bool observe(
        std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkPlan& expected) = 0;

    virtual ~IWindowsWireGuardNetworkApi() = default;
};

struct WindowsWireGuardNetworkJournalRecord {
    std::uint64_t interfaceLuid{0U};
    WindowsWireGuardNetworkPlan plan;
    WindowsWireGuardNetworkSnapshot snapshot;
    bool guardInstalled{false};
    std::vector<WireGuardIpPrefix> addressesAdded;
    bool ipv4MtuChanged{false};
    bool ipv6MtuChanged{false};
    std::vector<WireGuardIpPrefix> routesAdded;
    // Managed AWG uses one result per attempted route. Legacy records have no
    // result ledger and are conservatively upgraded during AWG registration.
    std::optional<std::vector<WindowsOwnedRouteReceipt>> routeCreationReceipts;
    WindowsOwnedRouteReceipt physicalRouteCreationReceipt{WindowsOwnedRouteReceipt::Unowned};
    std::optional<WindowsRouteInterfaceGuid> routeInterfaceGuid;
    std::optional<WindowsRouteInterfaceGuid> physicalRouteInterfaceGuid;
    bool dnsChanged{false};
    bool committed{false};
    bool underlayRouteAdded{false};
    bool physicalHostRouteAdded{false};

    [[nodiscard]] bool operator==(
        const WindowsWireGuardNetworkJournalRecord&)
        const noexcept = default;
};

enum class WindowsWireGuardNetworkJournalError {
    None,
    NotFound,
    InvalidRecord,
    Conflict,
    StorageFailure,
};

// Every leg journaled by this agent. An empty set with `None` means nothing is
// outstanding; that is a different answer from "the journal could not be read",
// and only the second one may block progress.
enum class WindowsWireGuardNetworkJournalLoadFailureStage : std::uint8_t {
    None,
    ProtectedDirectory,
    JournalLock,
    Enumeration,
    UnreadableFileName,
    TooManyLegs,
    ParseInvalid,
    RecordRead,
    LuidMismatch,
    Exception,
    InvalidLength,
};

struct WindowsWireGuardNetworkJournalLoad {
    std::vector<WindowsWireGuardNetworkJournalRecord> records;
    WindowsWireGuardNetworkJournalError error{
        WindowsWireGuardNetworkJournalError::None};
    // In-process diagnostics only; not serialized or accepted as state.
    WindowsWireGuardNetworkJournalLoadFailureStage failureStage{
        WindowsWireGuardNetworkJournalLoadFailureStage::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == WindowsWireGuardNetworkJournalError::None;
    }
};

[[nodiscard]] bool
isValidWindowsWireGuardNetworkJournalRecord(
    const WindowsWireGuardNetworkJournalRecord& record)
    noexcept;

// One durable record per interface. A single shared record could not describe
// two legs at once: writing the second would erase the first, and the erased
// one is the one still carrying traffic.
class IWindowsWireGuardNetworkJournal {
public:
    [[nodiscard]] virtual WindowsWireGuardNetworkJournalLoad
    load() = 0;

    [[nodiscard]] virtual WindowsWireGuardNetworkJournalError
    save(
        const WindowsWireGuardNetworkJournalRecord& record) = 0;

    // Drops only the expected leg generation, checked under the journal lock.
    // Removing the last leg does not remove its global protection policy.
    [[nodiscard]] virtual WindowsWireGuardNetworkJournalError
    clear(const WindowsWireGuardNetworkJournalRecord& expectedRecord) = 0;

    virtual ~IWindowsWireGuardNetworkJournal() = default;
};

class WindowsWireGuardNetworkPolicy final
    : public IWindowsWireGuardNetworkPolicy {
public:
    struct WindowsInverseTunnelBinding {
        std::uint64_t interfaceLuid{0U};
        std::vector<WireGuardIpAddress> dnsServers;
        std::vector<WireGuardIpAddress> sourceAddresses;
    };
    struct WindowsProfileDnsTunnelBinding {
        std::uint64_t interfaceLuid{0U};
        std::uint64_t generation{0U};
        std::vector<WireGuardIpAddress> dnsServers;
        std::vector<WireGuardIpAddress> sourceAddresses;
        bool lanAccess{false};
        std::optional<std::uint64_t> lanUnderlayLuid;
        std::vector<WireGuardIpPrefix> lanTunnelRoutes;
        std::vector<WireGuardIpPrefix> lanDeniedRoutes;
        bool blockingEnabled{true};
        bool routingRulesActive{false};
        bool routingRulesNeedDns{false};
        std::vector<WindowsRouteInterfaceGuid> adapterGuids;
    };
    // Install selected-address protection before admitting a connection or
    // returning a learned DNS answer. Protection outlives individual adapters.
    [[nodiscard]] bool synchronizeInversePolicy();
    void setInverseRoutingPublisher(std::function<bool(const std::vector<WireGuardIpPrefix>&)> publisher);
    [[nodiscard]] bool setInverseResolvedPrefixes(const std::vector<WireGuardIpPrefix>& prefixes,
        bool requireActiveBypass = false);
    [[nodiscard]] bool setInverseInfrastructurePrefixes(const std::vector<WireGuardIpPrefix>& prefixes);
    [[nodiscard]] std::optional<WindowsInverseTunnelBinding> activeInverseTunnel() const;
    // With busy supplied the watchdog can retain its last observation during
    // a native transaction and still expire an unresponsive loopback server.
    [[nodiscard]] std::optional<WindowsProfileDnsTunnelBinding> activeProfileDnsTunnel(
        bool blockingEnabled, bool* busy = nullptr) const;
    [[nodiscard]] bool configureRoutingRules(const SplitTunnelPolicy&,
        std::shared_ptr<const WindowsWireGuardRoutingRules>);
    [[nodiscard]] LocalAgentError replaceRoutingRules(const SplitTunnelPolicy&,
        std::shared_ptr<const WindowsWireGuardRoutingRules>);
    [[nodiscard]] bool routingRulesSelected() const;
    [[nodiscard]] bool routingRulesTunnelTarget(std::string_view host, const WireGuardIpAddress& address) const;
    // Close publication immediately even when a native update is in flight.
    // A false result leaves the gate closed and asks for a cleanup retry.
    [[nodiscard]] bool suspendRoutingAnswers();
    void resumeRoutingAnswers() noexcept;
    [[nodiscard]] WindowsRoutingDnsPublication publishRoutingAnswers(std::string_view, std::span<const WindowsRoutingDnsAddress>,
        WindowsInverseDnsTime, std::uint64_t tunnelLuid, bool allowPartial);
    [[nodiscard]] bool routingDnsNameBlocked(std::string_view, bool lan = false) const;
    [[nodiscard]] std::optional<WindowsInverseTunnelBinding> inverseTunnelBinding(std::uint64_t interfaceLuid) const;
    [[nodiscard]] std::optional<std::vector<WireGuardIpPrefix>> inversePlannedRoutes() const;
    WindowsWireGuardNetworkPolicy(
        std::shared_ptr<IWindowsWireGuardNetworkApi> api,
        std::shared_ptr<IWindowsWireGuardNetworkJournal>
            journal,
        std::shared_ptr<SplitTunnelPolicyStore> splitTunnel = {});

    [[nodiscard]] bool nativePayloadPolicySupported() const noexcept override;

    [[nodiscard]] bool registerAgentManagedEndpoint(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool registerAgentManagedRecoveryEndpoint(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration, bool durablePermitReceipt,
        const std::array<std::uint8_t, 16U>& expectedAdapterGuid) override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> unownedLegacyManagedRoute(std::uint64_t) const noexcept override;

    [[nodiscard]] bool prepare(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;

    [[nodiscard]] bool prepareStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>&
            excludedAdapterGuids) override;

    [[nodiscard]] bool prepareProbeStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;

    [[nodiscard]] bool prepareOwnedStandby(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;
    [[nodiscard]] bool retireStandbyProbePayload(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;

    [[nodiscard]] bool promoteStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;

    [[nodiscard]] bool prepareUserspaceEndpointLease(
        std::uint64_t leaseLuid, const WireGuardEndpoint& endpoint, bool endpointTcp,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;
    [[nodiscard]] bool prepareUserspaceStandby(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
        std::uint64_t endpointLeaseLuid) override;
    [[nodiscard]] std::vector<std::uint64_t> userspaceEndpointLeaseInterfaceLuids(
        std::uint64_t leaseLuid) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> userspaceEndpointLeaseUnderlayLuid(
        std::uint64_t leaseLuid) const noexcept override;
    [[nodiscard]] bool prepareUserspaceAdapterRetirement(
        std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] bool promoteStandbyAdoptingAddresses(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration) override;

    [[nodiscard]] bool suspendActive(
        std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] bool resumeActive(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;

    [[nodiscard]] bool observeStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;

    [[nodiscard]] bool prepareAdoptingAddresses(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;
    [[nodiscard]] bool prepareAdoptingAddresses(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp) override;

    [[nodiscard]] bool commit(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;
    [[nodiscard]] bool commit(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp) override;

    [[nodiscard]] bool prepareLanAdoptingAddresses(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp,
        std::optional<WireGuardIpAddress> lanGateway = {}, bool viaPrimary = false) override;
    [[nodiscard]] bool prepareLanPrimaryEndpoint(std::uint64_t bootstrapLuid,
        const WireGuardEndpoint& endpoint, const std::vector<WireGuardIpPrefix>& routes, bool endpointTcp) override;
    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> prepareLanEndpoint(
        std::uint64_t bootstrapLuid, const WireGuardEndpoint& endpoint,
        const std::vector<WireGuardIpPrefix>& routes, bool endpointTcp,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override;
    [[nodiscard]] bool commitLan(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp,
        std::optional<WireGuardIpAddress> lanGateway = {}, bool viaPrimary = false) override;

    [[nodiscard]] bool observe(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override;

    [[nodiscard]] bool observeCurrent(
        std::uint64_t interfaceLuid) override;

    [[nodiscard]] VpnAdapterResult updateUserspaceCaptureRoutes(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& routes) noexcept override;

    [[nodiscard]] std::shared_ptr<const WindowsWireGuardNetworkPlan> currentPayloadPlan(
        std::uint64_t interfaceLuid) const noexcept override;

    [[nodiscard]] bool rollback(
        std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] bool release(
        std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] bool releaseMissingInterface(
        std::uint64_t interfaceLuid) noexcept override;

    // Requires successful cleanup of every durable network obligation.
    [[nodiscard]] bool releaseGlobalGuard() noexcept;
    [[nodiscard]] bool canReleaseGlobalGuard() const noexcept;
    // Positive, durable proof: only detached per-slot retirement obligations
    // remain. It does not clear those records or authorize WFP/route cleanup.
    [[nodiscard]] bool retirementDebtIsolatedToUserspaceLeases(
        const std::vector<std::uint64_t>& allowedLeaseKeys) const noexcept;
    // Per-record admission proof for another engine; never slot-reuse or
    // permission to erase an outstanding journal/guard obligation.
    [[nodiscard]] bool isIsolatedUserspaceRetirementLuid(
        std::uint64_t interfaceLuid) const noexcept override;

    [[nodiscard]] bool journalHealthy()
        const noexcept override;
    [[nodiscard]] bool recoveryRequired()
        const noexcept override;
    [[nodiscard]] bool hasReplacementDebt()
        const noexcept override;
    [[nodiscard]] bool hasReplacementDebt(std::uint64_t interfaceLuid)
        const noexcept override;
    [[nodiscard]] std::vector<std::uint64_t>
    pendingInterfaceLuids() const noexcept override;

private:
    struct RoutingFilters {
        std::vector<WireGuardIpPrefix> direct, proxy;
        std::vector<WindowsRoutingRuleBlock> block;
        std::uint64_t underlayLuid{0U};
    };
    [[nodiscard]] bool prepareStandbyInternal(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids, bool exactOwnership);
    // One tunnel leg. `recovered` and `cleanupRequired` are per leg because
    // the obligations they describe are: an unreconciled leg from a previous
    // process says nothing about a leg this process brought up cleanly.
    struct Leg {
        WindowsWireGuardNetworkJournalRecord record;
        std::uint64_t diagnosticGeneration{nextWindowsRouteDiagnosticGeneration()};
        bool recovered{false};
        bool cleanupRequired{false};
        // A failed suspend may already have removed native payload state.
        // Only a proven resume or teardown clears this in-process debt.
        bool suspensionPending{false};
        // Positive in-process marker set only by the native retirement API,
        // never inferred from an untouched standby having empty route lists.
        bool userspaceRetirementPrepared{false};
        // A replacement on this LUID belongs to another generation. This
        // stale owner must never repeat native cleanup or erase its evidence.
        bool replacementDebt{false};
        // In-process identity obtained when the owned adapter is prepared.
        // Recovery never exposes a DNS binding until a new owner prepares it.
        std::optional<WindowsRouteInterfaceGuid> inverseInterfaceGuid;
        std::vector<WireGuardIpPrefix> userspaceCaptureRoutes;
        bool routingRules{false};
        std::vector<WireGuardIpPrefix> routingBaseRoutes;
        RoutingFilters routingFilters;
    };

    [[nodiscard]] Leg* findLeg(std::uint64_t interfaceLuid) noexcept;
    [[nodiscard]] const Leg* findLeg(
        std::uint64_t interfaceLuid) const noexcept;

    [[nodiscard]] bool anyRecoveredLocked() const noexcept;
    [[nodiscard]] bool registerManagedEndpointLocked(std::uint64_t, const WireGuardEndpoint&,
        const WireGuardConfiguration* legacyConfiguration = nullptr, bool durablePermitReceipt = false,
        const std::array<std::uint8_t, 16U>* expectedAdapterGuid = nullptr);
    [[nodiscard]] bool userspaceLeaseObservedLocked(const Leg& leg) const;
    [[nodiscard]] bool leaseReferencedLocked(std::uint64_t leaseLuid) const noexcept;
    [[nodiscard]] bool installPayloadGuardLocked(Leg& leg);
    [[nodiscard]] bool observePayloadLocked(const Leg& leg, bool staged = false) const;
    // True when an inverse leg is active and `address` is a selected
    // destination: a direct LAN transport there could only work through a
    // generic endpoint hole, which the selected-destination block outranks.
    [[nodiscard]] bool lanEndpointSelectedLocked(const WireGuardIpAddress& address) const;
    [[nodiscard]] std::optional<WindowsInverseTunnelBinding> inverseBindingLocked(const Leg& leg) const;
    [[nodiscard]] std::optional<std::uint64_t> profileDnsUnderlayLocked(const WireGuardEndpoint& endpoint,
        const std::vector<WindowsRouteInterfaceGuid>& adapterGuids) const;
    [[nodiscard]] bool promoteStandbyInternal(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
        bool adoptExistingAddresses);
    [[nodiscard]] bool durableEmptyConfirmedLocked() const;
    [[nodiscard]] bool interfaceVanishedLocked(
        std::uint64_t interfaceLuid) noexcept;
    [[nodiscard]] bool prepared(const Leg& leg) const noexcept;
    [[nodiscard]] bool hasSuspendedActive(std::uint64_t reserveLuid) const noexcept;
    [[nodiscard]] bool standbyProbeActiveRoutesPreferredLocked(std::uint64_t probeLuid,
        const std::vector<WireGuardIpPrefix>& routes) const;
    [[nodiscard]] bool persistCurrent(Leg& leg) noexcept;
    [[nodiscard]] bool persistNext(
        Leg& leg,
        WindowsWireGuardNetworkJournalRecord next) noexcept;
    [[nodiscard]] bool applyInterfaceConfigurationLocked(
        Leg& leg, bool adoptExistingAddresses);
    [[nodiscard]] bool addPayloadRouteLocked(Leg& leg, WireGuardIpPrefix route);
    [[nodiscard]] bool addPhysicalRouteLocked(Leg& leg);
    [[nodiscard]] bool removePhysicalRouteLocked(Leg& leg) noexcept;
    [[nodiscard]] bool removeInterfaceConfigurationLocked(
        Leg& leg, bool vanished) noexcept;
    [[nodiscard]] bool rollbackLocked(Leg& leg,
        WindowsRouteReason reason = WindowsRouteReason::PolicyRollback) noexcept;
    [[nodiscard]] bool releaseLocked(Leg& leg) noexcept;
    [[nodiscard]] bool prepareInternal(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        bool adoptExistingAddresses, bool lanOnly = false, bool endpointTcp = false,
        std::optional<WireGuardIpAddress> lanGateway = {}, bool viaPrimary = false);
    [[nodiscard]] bool commitInternal(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool lanOnly, bool endpointTcp,
        std::optional<WireGuardIpAddress> lanGateway = {}, bool viaPrimary = false);
    // Native WG/AWG callers may keep the base tunnel without optional bypass.
    // Userspace readiness must acquire these exceptions before route proof.
    [[nodiscard]] bool applyBypassLocked(std::uint64_t interfaceLuid) noexcept;
    [[nodiscard]] bool synchronizeBypassResolvedLocked(const std::vector<WireGuardIpPrefix>&,
        std::uint64_t activatingLuid = 0U, bool requireActive = false);
    [[nodiscard]] bool releaseBypassLocked(std::uint64_t interfaceLuid) noexcept;
    struct RoutingHost {
        WireGuardIpPrefix prefix;
        std::optional<RoutingRuleAction> action;
        bool blockTcp{false};
        bool blockUdp{false};
        bool operator==(const RoutingHost&) const = default;
    };
    struct RoutingAnswer {
        std::string name;
        WireGuardIpPrefix prefix;
        WindowsInverseDnsTime expires;
        std::optional<RoutingRuleAction> action;
        bool matchedName;
        bool blockTcp;
        bool blockUdp;
        bool allowDirect;
        bool allowProxy;
    };
    [[nodiscard]] LocalAgentError applyRoutingRulesLocked(Leg&, const WindowsWireGuardRoutingRules*,
        const std::vector<RoutingHost>&, bool incremental = false);
    [[nodiscard]] bool setRoutingFiltersLocked(const Leg&, const RoutingFilters&, bool active,
        bool incremental = false);
    [[nodiscard]] bool routingFiltersLocked(const Leg&, const WindowsWireGuardRoutingRules&,
        const std::vector<RoutingHost>&,
        std::vector<WireGuardIpPrefix>& proxy, std::vector<WindowsRoutingRuleBlock>& block) const;
    [[nodiscard]] std::vector<RoutingHost> projectRoutingAnswersLocked(
        const WindowsWireGuardRoutingRules&, std::vector<RoutingAnswer>&) const;
    [[nodiscard]] bool withdrawRoutingRulesDirectLocked(Leg&);
    [[nodiscard]] WindowsWireGuardNetworkPlan makePayloadPlan(const WireGuardConfiguration&) const;
    [[nodiscard]] WindowsWireGuardNetworkPlan makeProbePayloadPlan(const WireGuardConfiguration&) const;
    [[nodiscard]] bool synchronizeInversePolicyLocked(const std::vector<WireGuardIpPrefix>& learned);
    [[nodiscard]] bool refreshInverseRoutesLocked(Leg&, const std::vector<WireGuardIpPrefix>&,
        bool verify = true);

    std::shared_ptr<IWindowsWireGuardNetworkApi> api_;
    std::shared_ptr<IWindowsWireGuardNetworkJournal> journal_;
    mutable std::mutex mutex_;
    std::vector<Leg> legs_;
    // The last physical adapter chosen for LAN DNS; positive results only.
    struct ProfileDnsUnderlay {
        WireGuardEndpoint endpoint;
        std::vector<WindowsRouteInterfaceGuid> adapterGuids;
        std::uint64_t interfaceLuid{0U};
        std::chrono::steady_clock::time_point selectedAt{};
    };
    mutable std::optional<ProfileDnsUnderlay> profileDnsUnderlay_;
    std::vector<std::uint64_t> managedEndpointLuids_;
    bool journalHealthy_{false};
    std::shared_ptr<SplitTunnelPolicyStore> splitTunnel_;
    // Bypass routes are per physical network, shared by every leg that holds
    // the policy (make-before-break): removed with the last of them.
    std::vector<WindowsBypassRoute> bypassRoutes_;
    std::vector<WireGuardIpPrefix> bypassLearnedPrefixes_;
    std::vector<std::uint64_t> bypassLegs_;
    bool bypassCleanupRequired_{false};
    std::shared_ptr<const WindowsWireGuardRoutingRules> routingRules_;
    SplitTunnelPolicy routingRulesSource_;
    std::vector<RoutingAnswer> routingAnswers_;
    std::vector<RoutingHost> routingHosts_;
    std::atomic<bool> routingAnswersSuspended_{false};
    std::vector<WindowsBypassRoute> routingBypassRoutes_;
    std::vector<WireGuardIpPrefix> inverseLearnedPrefixes_;
    std::vector<WireGuardIpPrefix> inverseInfrastructurePrefixes_;
    std::function<bool(const std::vector<WireGuardIpPrefix>&)> inverseRoutingPublisher_;
    mutable std::mutex inverseMutex_;
};

} // namespace devour::agent

#endif
