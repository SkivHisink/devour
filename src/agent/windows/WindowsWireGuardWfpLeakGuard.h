#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsForeignVpnInventory.h"
#include "agent/windows/WindowsDirectLanPolicy.h"
#include "agent/windows/WindowsLanDns.h"
#include <fwpmu.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>
#include <filesystem>
#include <string_view>
#include <chrono>
#include <functional>
#include <utility>

namespace devour::agent {

enum class WindowsWfpGuardConditionKind : std::uint8_t {
    NextHopInterface,
    RemoteAddress,
    IpProtocol,
    LocalPort,
    RemotePort,
    // The interface the connection's local address belongs to, as the
    // official WireGuard client's tunnel permit uses it (integerValue = LUID).
    LocalInterface,
    // FWPM_CONDITION_FLAGS with every bit of integerValue set
    // (FWP_MATCH_FLAGS_ALL_SET), e.g. FWP_CONDITION_FLAG_IS_LOOPBACK.
    Flags,
    ApplicationId,
    UserIdentity,
    // Supplemental dynamic response-reauthorization conditions only. The
    // persistent role/tag schema does not acquire any new identity.
    ArrivalInterface,
    NextHopInterfaceEmpty,
    NextHopInterfaceNotEqual,
    LocalInterfaceNotEqual,
};

struct WindowsWfpGuardCondition {
    WindowsWfpGuardConditionKind kind{
        WindowsWfpGuardConditionKind::NextHopInterface};
    std::uint64_t integerValue{0U};
    std::optional<WireGuardIpPrefix> addressPrefix;
    std::vector<std::uint8_t> applicationId;
    std::vector<std::uint8_t> userSecurityDescriptor;

    [[nodiscard]] bool operator==(
        const WindowsWfpGuardCondition&) const noexcept = default;
};

enum class WindowsWfpGuardFilterRole : std::uint8_t {
    TunnelIpv4,
    TunnelIpv6,
    EndpointIpv4,
    EndpointIpv6,
    LoopbackIpv4,
    LoopbackIpv6,
    DhcpIpv4,
    DhcpIpv6,
    BlockIpv4,
    BlockIpv6,
    LanTunnelIpv4,
    LanEndpointIpv4,
    LanEndpointIpv6,
    LanBlockIpv4,
    // Split tunnelling (exclude): a public prefix may leave over any interface,
    // but never DNS to it. Bound to the primary tunnel that carries the policy.
    BypassPermitIpv4,
    BypassDnsBlockIpv4,
    InverseBlockIpv4,
    InverseBlockIpv6,
    InverseTunnelIpv4,
    InverseTunnelIpv6,
    ApplicationBlockIpv4,
    ApplicationBlockIpv6,
    ApplicationTunnelIpv4,
    ApplicationTunnelIpv6,
    ApplicationBypassIpv4,
    ApplicationBypassIpv6,
    ApplicationComplementBlockIpv4,
    ApplicationComplementBlockIpv6,
    ApplicationLoopbackIpv4,
    ApplicationLoopbackIpv6,
    ApplicationDhcpIpv4,
    ApplicationDhcpIpv6,
    RoutingDirectIpv4,
    RoutingDirectResponseIpv4,
    RoutingDirectDnsBlockIpv4,
    RoutingProxyBlockIpv4,
    RoutingProxyBlockIpv6,
    RoutingProxyTunnelIpv4,
    RoutingProxyTunnelIpv6,
    RoutingProxyResponseIpv4,
    RoutingProxyResponseIpv6,
    RoutingBlockIpv4,
    RoutingBlockIpv6,
    RoutingFallbackBlockIpv4,
    RoutingFallbackBlockIpv6,
    // Legacy roles retain their numbering, keys and ownership tags. Inverse
    // roles require capability admission and carry the complete IPv6 prefix
    // in ownership schema 4; exact-container cleanup can retire stale actions.
};

// Whether a role describes policy that belongs to the guard as a whole or to
// one tunnel. The distinction decides what a per-tunnel removal is allowed to
// touch: taking one tunnel down must never delete the block that protects the
// tunnels still running.
enum class WindowsWfpGuardFilterScope : std::uint8_t {
    Global,
    Tunnel,
    LanPolicy,
};

[[nodiscard]] WindowsWfpGuardFilterScope windowsWfpGuardRoleScope(
    WindowsWfpGuardFilterRole role) noexcept;

enum class WindowsWfpGuardAction : std::uint8_t {
    Permit,
    Block,
};

struct WindowsWfpGuardFilter {
    WindowsWfpGuardFilterRole role{
        WindowsWfpGuardFilterRole::BlockIpv4};
    WireGuardAddressFamily family{
        WireGuardAddressFamily::Ipv4};
    WindowsWfpGuardAction action{
        WindowsWfpGuardAction::Block};
    std::uint8_t weight{0U};
    // Dynamic pinned-engine escape blocks outrank every ordinary range.
    bool maximumWeight{false};
    // Canonical Strict/legacy representation. The native Normal session
    // projects ALL roles to dynamic lifetime without changing enforcement.
    bool persistent{true};
    // Interface this filter belongs to, or zero for Global scope. Part of the
    // filter's durable identity: two tunnels must not share one filter object.
    std::uint64_t scopeLuid{0U};
    std::vector<WindowsWfpGuardCondition> conditions;
    // Distinguishes multiple LAN prefixes on the same interface.
    std::optional<WireGuardIpPrefix> lanPrefix;

    [[nodiscard]] bool operator==(
        const WindowsWfpGuardFilter&) const noexcept = default;
};

namespace detail {
// Full-open cleanup and proof include retained selectors. Only ordinary R2
// failure recovery may request the selective-preserving scope explicitly.
[[nodiscard]] bool windowsWfpOwnedBlockSweepIncludesRole(
    WindowsWfpGuardFilterRole role, bool includeRetainedSplit = true) noexcept;
// Pure native query projection used by the actual collector. Its provider
// pointer borrows immutable process-lifetime storage; no BFE operation occurs.
[[nodiscard]] FWPM_FILTER_ENUM_TEMPLATE0 windowsWfpOwnedBlockSweepEnumeration(
    const GUID& layer, bool removeStalePermits, bool unrecognisedOnly) noexcept;
// Notification refresh shares the native mutation lease with reset/rearm.
// Interrupted notifications do no native IO; teardown belongs to Stop and to
// the mutation that observes interruption at either side of its commit.
void runWindowsWfpNetworkNotification(std::mutex& nativeMutex, const std::atomic<bool>& interrupted,
    const std::function<void()>& ordinaryRefresh) noexcept;
// Borrows the exact native projection used by publication/readback. No BFE
// operation occurs; the projected pointers remain valid only in the callback.
[[nodiscard]] bool visitWindowsWfpGuardFilterProjection(const WindowsWfpGuardFilter& filter,
    const std::function<bool(const FWPM_FILTER0&)>& visitor) noexcept;
// Pure live-registry recognition shared by native enumeration and fake
// transaction publication tests. This alone is not proof of BFE presence.
[[nodiscard]] bool windowsWfpManagedAwgFilterIsRegistered(const FWPM_FILTER0&) noexcept;
}

struct WindowsWfpGuardTunnel {
    std::uint64_t interfaceLuid{0U};
    WireGuardEndpoint endpoint;
    std::vector<WireGuardIpPrefix> lanRoutes;
    bool endpointTcp{false};
    bool endpointOnly{false};
    // Nested LAN uses the primary tunnel permit, never a physical endpoint hole.
    bool viaPrimary{false};
    // Public IPv4 prefixes this primary tunnel lets bypass it (split tunnel).
    std::vector<WireGuardIpPrefix> bypassRoutes;
    // Another owner supplies the endpoint permit: RAWG0005 uses its exact
    // app-id dynamic permit; userspace payload legs reference a durable lease.
    bool agentManagedEndpoint{false};
    // Routing rules use the full guard while this leg is live, including
    // while Direct routes have yet to earn their underlay permit.
    bool routingRulesActive{false};
    bool routingLanAccess{false};
    bool routingNoBlocking{false};
    std::uint64_t routingDirectUnderlayLuid{0U};
    std::vector<WireGuardIpPrefix> routingDirect;
    std::vector<WireGuardIpPrefix> routingProxy;
    std::vector<WindowsRoutingRuleBlock> routingBlock;
    std::uint64_t endpointUnderlayLuid{0U};
    std::vector<std::uint8_t> endpointApplicationId;

    [[nodiscard]] bool operator==(
        const WindowsWfpGuardTunnel&) const noexcept = default;
};

// Upper bound on tunnels held at once. A cap is deliberate: every tunnel adds
// filters that are classified on every connection attempt, and an unbounded
// pool would trade leak-guard latency for redundancy nobody asked for.
inline constexpr std::size_t MaximumWindowsWfpGuardTunnels =
    MaximumWindowsWireGuardNetworkLegs;

// The complete policy the guard wants installed, for every tunnel at once.
// Reconciling a whole desired state is what makes make-before-break
// expressible: adding a tunnel is a diff, not a wholesale replacement that
// would take the running tunnel's filters with it.
struct WindowsWfpGuardDesiredState {
    std::vector<WindowsWfpGuardTunnel> tunnels;
    std::vector<WindowsWfpGuardFilter> filters;
    std::vector<WireGuardIpPrefix> retainedLanRoutes;
    bool inverseMode{false};
    std::vector<WireGuardIpPrefix> inversePrefixes;
    bool globalGuardEnabled{false};
    SplitTunnelMode applicationsMode{SplitTunnelMode::Off};
    std::vector<std::vector<std::uint8_t>> applications;

    [[nodiscard]] bool operator==(
        const WindowsWfpGuardDesiredState&) const noexcept = default;
};

// These filters are supplemental dynamic permits in the existing sublayer,
// never new persistent role/tag identities. Transport is scoped to the exact
// kernel System or protected OpenVPN application identity and an underlay.
struct WindowsWfpForeignApplication {
    std::filesystem::path executablePath;
    std::vector<std::uint8_t> applicationId;
    WindowsOpenVpnImageProof imageProof{WindowsOpenVpnImageProof::Protected};
};
[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>>
makeWindowsWfpForeignSplitPermits(const WindowsForeignVpnInventory& inventory,
    std::span<const std::uint8_t> systemApplicationId,
    std::span<const WindowsWfpForeignApplication> openVpnApplications);

[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>>
makeWindowsWfpDirectLanPermits(const WindowsDirectLanPolicy& policy, bool routingRules = false,
    bool routedPrivate = false);

// Independent, process-owned UDP/TCP-53 policy for a tunnel-default DNS path.
// Only payload tunnel interfaces and local loopback DNS are permitted; no
// physical DNS or application wildcard. Include modes pass an empty inventory:
// their unselected names/applications keep direct DNS, while selected names
// retain the independent NRPT/tunnel resolver path. This separate dynamic
// sublayer never represents kill-switch debt.
[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>>
makeWindowsWfpTunnelDnsProtection(std::span<const WindowsWfpGuardTunnel> tunnels);

[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>>
makeWindowsWfpTunnelIpv6Protection(std::span<const WindowsWfpGuardTunnel> tunnels,
    std::span<const std::uint64_t> limitedPayloads);

struct WindowsWfpLanDnsCaller {
    std::vector<std::uint8_t> applicationId;
    std::vector<std::uint8_t> userSecurityDescriptor;
};

[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>>
makeWindowsWfpLanDnsPermits(const WindowsLanDnsBinding&, std::span<const WindowsWfpLanDnsCaller>);

// The policy model describes the historical durable representation. Normal
// mode projects every filter (including LAN blocks) into a process-owned BFE
// session; only an explicitly selected Strict/legacy mode retains persistence.
[[nodiscard]] WindowsWfpGuardFilter windowsWfpGuardFilterForLifetime(
    const WindowsWfpGuardFilter& filter, bool persistent);

// An explicit Strict choice or retained reconnect keeps its BLOCK lifetime
// even when a neighbour's independently proven permits are dynamic.
[[nodiscard]] bool windowsWfpGuardPersistentLifetime(
    bool strictRequested, std::span<const WindowsWfpGuardFilter> coexistence,
    bool sessionOnly = false, bool inverseMode = false) noexcept;

// The complete proof is computed before this atomic supplemental-permit swap.
// A transient native failure preserves the existing owned blocking policy.
class IWindowsWfpCoexistencePublication {
public:
    [[nodiscard]] virtual bool releaseOwnedBlocks() noexcept = 0;
    [[nodiscard]] virtual bool publishPermits() noexcept = 0;
    virtual ~IWindowsWfpCoexistencePublication() = default;
};

[[nodiscard]] bool publishWindowsWfpCoexistencePermits(
    IWindowsWfpCoexistencePublication& publication) noexcept;

// Publication failures do not depend on an optional managed-start diagnostic
// scope. Ordinals are zero based; UINT32_MAX means a session/metadata failure.
struct WindowsWfpCoexistencePublicationDetail {
    std::uint32_t operation{0U};
    std::uint32_t status{0U};
    std::uint32_t filterOrdinal{UINT32_MAX};
    std::uint32_t role{UINT32_MAX};
    std::uint32_t conditionKinds{0U};
    std::uint32_t conditionCount{0U};
    std::array<std::uint64_t, 4U> conditionDigest{};
    std::uint64_t applicationIdBytes{0U};
};
using WindowsWfpCoexistencePublicationObserver = std::function<void(
    const WindowsWfpCoexistencePublicationDetail&)>;

// The native injection boundary is the actual FWPM_FILTER0 passed to BFE,
// after app-id, layer, condition, weight and ownership projection.
class IWindowsWfpCoexistenceFilterApi {
public:
    [[nodiscard]] virtual DWORD addFilter(HANDLE engine, const FWPM_FILTER0& filter,
        PSECURITY_DESCRIPTOR security) = 0;
    virtual ~IWindowsWfpCoexistenceFilterApi() = default;
};
[[nodiscard]] bool addWindowsWfpCoexistenceFilter(IWindowsWfpCoexistenceFilterApi& api,
    HANDLE engine, PSECURITY_DESCRIPTOR security, const WindowsWfpGuardFilter& filter,
    const GUID& provider, const GUID& subLayer, const GUID& key, std::uint32_t ordinal,
    WindowsWfpCoexistencePublicationDetail& detail,
    bool xrayEndpoint = false, bool dnsGuard = false) noexcept;

// Opt-in native diagnostic: isolated dynamic provider/sublayer keys, identical
// production filter projection, one read/write transaction, ABORT only. Neither
// existing policy nor the recognition registry is changed. Pins must remain
// held by the caller for this whole call, just as production holds them.
[[nodiscard]] bool dryRunWindowsWfpCoexistencePermits(
    std::span<const WindowsWfpGuardFilter> filters,
    const WindowsWfpCoexistencePublicationObserver& observer) noexcept;
[[nodiscard]] bool windowsWfpCoexistenceFailureRequiresOpen(
    WindowsForeignVpnInventoryError error, bool persistentProtectionRequested = false,
    bool applicationPolicyActive = false) noexcept;

struct WindowsWfpOwnedPolicyFilterSnapshot {
    bool providerKeyMatches{false};
    bool subLayerKeyMatches{false};
    bool ownershipTagMatches{false};
    // Disabled stale filters are still owned WFP remnants. Uninstall cleanup
    // requires the exact provider/sublayer boundary, including its markers.
    bool disabled{false};
    bool bootTime{false};
    // Direct WFP actions under both exact owned keys remain recoverable even
    // when their old tag schema is no longer understood. Unknown callouts do
    // not acquire this authority.
    bool permitAction{false};
    bool blockAction{false};

    [[nodiscard]] bool operator==(
        const WindowsWfpOwnedPolicyFilterSnapshot&) const noexcept = default;
};

struct WindowsWfpOwnedPolicySnapshot {
    bool providerPresent{false};
    bool providerMarkerMatches{false};
    bool subLayerPresent{false};
    bool subLayerProviderKeyMatches{false};
    bool subLayerMarkerMatches{false};
    std::vector<WindowsWfpOwnedPolicyFilterSnapshot> filters;

    [[nodiscard]] bool operator==(
        const WindowsWfpOwnedPolicySnapshot&) const noexcept = default;
};

[[nodiscard]] bool windowsWfpOwnedPolicySnapshotIsSafeToRemove(
    const WindowsWfpOwnedPolicySnapshot& snapshot) noexcept;

// Explicit open-mode recovery accepts obsolete filter schemas, but only a
// BLOCK action inside both exactly owned containers. A tag is recognition
// metadata, not an additional authority to keep our obsolete block installed.
[[nodiscard]] bool windowsWfpOwnedBlockIsSafeToRemove(
    const WindowsWfpOwnedPolicySnapshot& boundary,
    const WindowsWfpOwnedPolicyFilterSnapshot& filter,
    bool blockAction) noexcept;
[[nodiscard]] bool windowsWfpOwnedPermitIsSafeToRemove(
    const WindowsWfpOwnedPolicySnapshot& boundary,
    const WindowsWfpOwnedPolicyFilterSnapshot& filter,
    bool liveRegistered) noexcept;

struct WindowsWfpGuardFilterEnumerationOptions {
    bool includeDisabled{true};
    bool includeBootTime{true};
};

[[nodiscard]] WindowsWfpGuardFilterEnumerationOptions
windowsWfpGuardFilterEnumerationOptions() noexcept;

[[nodiscard]] bool windowsWfpGuardNeedsLifetimeBarrier(
    const WindowsWfpGuardDesiredState& desired) noexcept;
[[nodiscard]] bool windowsWfpGuardNeedsForeignVpnInventory(
    const WindowsWfpGuardDesiredState& desired) noexcept;

// Every publication, readback, health and notification evaluation derives its
// transport authority from the same canonical policy. Diagnostic probes use
// this projection too; the ordinary protected-tunnel default is never inferred
// from a missing or failed native image.
[[nodiscard]] inline WindowsForeignVpnInventoryPolicy windowsWfpForeignVpnInventoryPolicy(
    const WindowsWfpGuardDesiredState& desired) noexcept
{
    return desired.applicationsMode == SplitTunnelMode::Off
        ? WindowsForeignVpnInventoryPolicy::ProtectedTunnel : WindowsForeignVpnInventoryPolicy::ApplicationLanOnly;
}

[[nodiscard]] inline WindowsForeignVpnTransportConfiguration windowsWfpForeignVpnTransportConfiguration(
    const WindowsWfpGuardDesiredState& desired,
    std::vector<WindowsForeignVpnRememberedEndpoint>* remembered = nullptr,
    WindowsForeignVpnProofObserver observer = {})
{
    WindowsForeignVpnTransportConfiguration configuration;
    configuration.allowLanOnlyOpenVpnSockets = windowsWfpForeignVpnInventoryPolicy(desired) ==
        WindowsForeignVpnInventoryPolicy::ApplicationLanOnly;
    // Only an already-required Apps inventory may learn or reuse endpoints.
    // Full/Sites do not expand their proof work for a future Apps connection.
    configuration.reconnectWaitBudgetMs = configuration.allowLanOnlyOpenVpnSockets ? 8000U : 0U;
    if (configuration.allowLanOnlyOpenVpnSockets) configuration.rememberedOpenVpnEndpoints = remembered;
    for (const auto& tunnel : desired.tunnels)
        if (!tunnel.endpointOnly && tunnel.lanRoutes.empty()) configuration.ownedTunnelLuids.push_back(tunnel.interfaceLuid);
    configuration.observer = std::move(observer);
    return configuration;
}

using WindowsWfpGuardFilterIdentity = std::array<std::uint8_t, 16>;

enum class WindowsWfpGuardProviderStatus : std::uint8_t {
    Absent,
    ActiveOwned,
    DisabledOwned,
    Foreign,
    Error,
};

enum class WindowsWfpProtectionObservation : std::uint8_t {
    Unknown = 0,
    Absent,
    OwnedOpen,
    Protected,
};

// A failed BFE read is not positive evidence that an owned BLOCK remains.
enum class WindowsWfpOwnedBlockObservation : std::uint8_t { Unknown, Absent, Present };
enum class WindowsWfpPolicyObservation : std::uint8_t { Unavailable, Mismatch, Matches };

class WindowsWfpDeferredOpenRetryBudget final {
public:
    explicit WindowsWfpDeferredOpenRetryBudget(const std::chrono::steady_clock::time_point now) noexcept
        : next_(now + std::chrono::seconds(5)) {}
    [[nodiscard]] bool admit(const std::chrono::steady_clock::time_point now) noexcept
    {
        if (complete_ || now < next_) return false;
        next_ = now + (attempts_++ == 0U ? std::chrono::seconds(15) : std::chrono::seconds(30));
        if (attempts_ > 2U) attempts_ = 2U;
        return true;
    }
    void complete() noexcept { complete_ = true; }
private:
    std::chrono::steady_clock::time_point next_;
    unsigned attempts_{0U};
    bool complete_{false};
};

class IWindowsWfpReconciliationTransaction {
public:
    [[nodiscard]] virtual bool begin() noexcept = 0;
    [[nodiscard]] virtual WindowsWfpGuardProviderStatus
    providerStatus() noexcept = 0;
    [[nodiscard]] virtual bool subLayerIsOwned() noexcept = 0;
    [[nodiscard]] virtual bool collectOwnedFilters(
        std::vector<WindowsWfpGuardFilterIdentity>& identities,
        bool& allRecognised) noexcept = 0;
    [[nodiscard]] virtual std::optional<std::vector<WireGuardIpPrefix>>
    readLanRoutes(
        std::span<const WindowsWfpGuardFilterIdentity> installed,
        bool allowDisabledFilters) noexcept = 0;
    [[nodiscard]] virtual std::optional<bool> readGlobalGuardEnabled(
        std::span<const WindowsWfpGuardFilterIdentity> installed) noexcept = 0;
    [[nodiscard]] virtual bool addProviderAndSubLayer() noexcept = 0;
    [[nodiscard]] virtual bool deleteFilters(
        std::span<const WindowsWfpGuardFilterIdentity> identities) noexcept = 0;
    [[nodiscard]] virtual bool deleteSubLayer() noexcept = 0;
    [[nodiscard]] virtual bool deleteProvider() noexcept = 0;
    [[nodiscard]] virtual bool filterMatches(
        const WindowsWfpGuardFilter& desired,
        const WireGuardEndpoint& endpoint) noexcept = 0;
    [[nodiscard]] virtual bool deleteFilter(
        WindowsWfpGuardFilterIdentity identity) noexcept = 0;
    [[nodiscard]] virtual bool addFilter(
        const WindowsWfpGuardFilter& desired,
        const WireGuardEndpoint& endpoint) noexcept = 0;
    [[nodiscard]] virtual bool commit() noexcept = 0;
    // A timeout escape may be published while a native call owns the normal
    // policy mutex. Fence both sides of the eventual BFE commit.
    [[nodiscard]] virtual bool blockingInterrupted() const noexcept { return false; }
    [[nodiscard]] virtual bool removeInterruptedBlocks() noexcept { return false; }

    virtual ~IWindowsWfpReconciliationTransaction() = default;
};

[[nodiscard]] bool reconcileWindowsWfpGuardPolicyTransaction(
    IWindowsWfpReconciliationTransaction& transaction,
    const WindowsWfpGuardDesiredState& requested,
    bool createIfAbsent = true) noexcept;

// Read-only ownership/recognition evidence; a disabled or foreign provider is
// never proof that a persistent global block is enforcing protection.
[[nodiscard]] WindowsWfpProtectionObservation observeWindowsWfpProtectionTransaction(
    IWindowsWfpReconciliationTransaction& transaction) noexcept;

class IWindowsWfpOwnedPolicyRemovalTransaction {
public:
    [[nodiscard]] virtual bool begin() noexcept = 0;
    [[nodiscard]] virtual std::optional<WindowsWfpOwnedPolicySnapshot>
    loadExactlyOwnedPolicySnapshot() noexcept = 0;
    [[nodiscard]] virtual bool deleteFilters() noexcept = 0;
    [[nodiscard]] virtual bool deleteSubLayer() noexcept = 0;
    [[nodiscard]] virtual bool deleteProvider() noexcept = 0;
    [[nodiscard]] virtual bool commit() noexcept = 0;
    [[nodiscard]] virtual bool verifyAbsent() noexcept = 0;

    virtual ~IWindowsWfpOwnedPolicyRemovalTransaction() = default;
};

[[nodiscard]] bool removeWindowsWfpOwnedPolicyTransaction(
    IWindowsWfpOwnedPolicyRemovalTransaction& transaction) noexcept;
// Removal proof includes exact disabled/boot-time objects, unlike health.
[[nodiscard]] bool recognizeWindowsWfpOwnedPolicyForRemoval(
    IWindowsWfpOwnedPolicyRemovalTransaction& transaction) noexcept;

[[nodiscard]] std::optional<WindowsWfpGuardDesiredState>
makeWindowsWfpGuardDesiredState(
    std::span<const WindowsWfpGuardTunnel> tunnels,
    std::span<const WireGuardIpPrefix> retainedLanRoutes = {},
    bool globalGuardEnabled = false, bool inverseMode = false,
    std::span<const WireGuardIpPrefix> inversePrefixes = {},
    SplitTunnelMode applicationsMode = SplitTunnelMode::Off,
    std::span<const std::vector<std::uint8_t>> applications = {});

[[nodiscard]] bool isValidWindowsLanRoutes(
    std::span<const WireGuardIpPrefix> routes) noexcept;

[[nodiscard]] bool isValidWindowsBypassRoutes(
    std::span<const WireGuardIpPrefix> routes) noexcept;

// Pure native identity projection, shared by installation and model tests.
[[nodiscard]] std::array<std::uint8_t, 16> windowsWfpGuardFilterIdentity(
    const WindowsWfpGuardFilter& filter) noexcept;

inline constexpr std::size_t WindowsWfpGuardLegacyOwnershipTagBytes = 36U;
inline constexpr std::size_t WindowsWfpGuardOwnershipTagBytes = 40U;
inline constexpr std::size_t WindowsWfpGuardMaximumOwnershipTagBytes = 52U;

[[nodiscard]] std::array<
    std::uint8_t,
    WindowsWfpGuardMaximumOwnershipTagBytes>
windowsWfpGuardOwnershipTagBuffer(
    const WindowsWfpGuardFilter& filter,
    const WireGuardEndpoint& endpoint) noexcept;

[[nodiscard]] std::size_t windowsWfpGuardOwnershipTagSize(
    const WindowsWfpGuardFilter& filter) noexcept;

[[nodiscard]] std::vector<std::uint8_t> windowsWfpGuardOwnershipTagBytes(
    const WindowsWfpGuardFilter& filter,
    const WireGuardEndpoint& endpoint);

[[nodiscard]] bool windowsWfpGuardOwnsTag(
    std::span<const std::uint8_t> tag) noexcept;

class IWindowsWfpNativeApi {
public:
    [[nodiscard]] virtual bool supportsStandbyProbeGuard() const noexcept { return false; }
    [[nodiscard]] virtual bool installStandbyProbeGuard(std::uint64_t,
        std::span<const WireGuardIpAddress>) noexcept { return false; }
    [[nodiscard]] virtual bool observeStandbyProbeGuard(std::uint64_t) noexcept { return false; }
    [[nodiscard]] virtual bool removeStandbyProbeGuard(std::uint64_t) noexcept { return true; }
    [[nodiscard]] virtual bool reconcileTunnelDnsProtection(
        std::span<const WindowsWfpGuardTunnel>) noexcept { return true; }
    [[nodiscard]] virtual bool observeTunnelDnsProtection(
        std::span<const WindowsWfpGuardTunnel>) noexcept { return true; }
    [[nodiscard]] virtual bool reconcileTunnelIpv6Protection(std::span<const WindowsWfpGuardTunnel>,
        std::span<const std::uint64_t> limitedPayloads) noexcept { return limitedPayloads.empty(); }
    [[nodiscard]] virtual bool observeTunnelIpv6Protection() noexcept { return true; }
    [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>> applicationIdForExecutable(
        std::string_view) noexcept { return std::nullopt; }
    [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>> applicationIdForLiveExecutable(
        std::string_view path) noexcept { return applicationIdForExecutable(path); }
    [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>> currentApplicationId() noexcept
    { return std::nullopt; }
    [[nodiscard]] virtual bool setDirectLanChoice(
        const std::optional<WireGuardEndpoint>& endpoint, bool choiceUnavailable = false) noexcept
    { (void)choiceUnavailable; return !endpoint; }
    // Atomic-only emergency latch. It must never acquire the policy mutex or
    // perform native IO; a separate exact-owned sweep restores connectivity.
    virtual void interruptBlockingOpenOnly() noexcept {}
    virtual void deferBootstrapAuthorityReconciliation(bool) noexcept {}
    // Caller proves engine/route quiescence and holds the wrapper's mutation
    // lease. Implementations must fence their own old native transactions.
    // Independent owner opening deliberately leaves the native object's old
    // publication intent intact. Retire that stopped intent only under the
    // native mutation lease and a fresh full owned-BLOCK absence proof, before the
    // separate interruption reset. No native filters or selector preferences
    // gain replacement authority from this metadata-only completion.
    [[nodiscard]] virtual bool retireStoppedOwnerReleaseAfterCleanup() noexcept { return true; }
    [[nodiscard]] virtual bool resetBlockingInterruptionAfterCleanup() noexcept { return false; }
    // Production keeps one native lease across retirement and the independent
    // reset proof. The default preserves separate implementations at injected
    // native boundaries; neither proof may be omitted.
    [[nodiscard]] virtual bool retireAndResetStoppedOwnerReleaseAfterCleanup() noexcept
    { return retireStoppedOwnerReleaseAfterCleanup() && resetBlockingInterruptionAfterCleanup(); }
    [[nodiscard]] virtual bool setProtectionPersistence(bool) noexcept
    { return true; }
    [[nodiscard]] virtual bool setSessionOnlyPolicyLifetime(bool) noexcept { return true; }
    // Bring policy to `desired` plus any durably retained LAN CIDR blocks in
    // one transaction within the current lifetime. An explicit mode handoff
    // uses a temporary dynamic deny barrier between BFE sessions. Only
    // releaseLanPolicy may ordinarily remove retained LAN blocks.
    // Filters that already match are left untouched: re-adding an unchanged
    // filter is a policy change, and policy changes cost existing flows a
    // reauthorization they may not survive.
    // Cleanup passes createIfAbsent=false so an ordinary clean service start
    // cannot install a block that the user previously released. Existing
    // persistent protection is still reconciled and retained atomically.
    [[nodiscard]] virtual bool reconcileAtomically(
        const WindowsWfpGuardDesiredState& desired,
        bool createIfAbsent = true) noexcept = 0;
    // Only an authenticated selector publication may replace retained Q with
    // an ordinary global/open projection. Ordinary recovery reconciliation
    // retains its refusal to forget an inherited selective policy.
    [[nodiscard]] virtual bool reconcileAuthorizedSelectorPolicyAtomically(
        const WindowsWfpGuardDesiredState& desired, bool createIfAbsent = true) noexcept
    { return reconcileAtomically(desired, createIfAbsent); }
    [[nodiscard]] virtual bool updateRoutingRulesAtomically(WindowsWfpGuardTunnel) noexcept { return false; }

    [[nodiscard]] virtual bool observeExactly(
        const WindowsWfpGuardDesiredState& desired) noexcept = 0;
    [[nodiscard]] virtual WindowsWfpPolicyObservation observeExactlyState(
        const WindowsWfpGuardDesiredState& desired) noexcept
    {
        if (observeExactly(desired)) return WindowsWfpPolicyObservation::Matches;
        return observeProtectionPolicy() == WindowsWfpProtectionObservation::Unknown
            ? WindowsWfpPolicyObservation::Unavailable : WindowsWfpPolicyObservation::Mismatch;
    }

    // Remove the guard entirely, including provider and sublayer. Separate
    // from tunnel removal on purpose: this is the only operation allowed to
    // stop blocking traffic.
    [[nodiscard]] virtual bool disableGlobally() noexcept = 0;
    // Native uninstall-only cleanup. Removes every exactly Devour-owned WFP
    // object, including stale tunnel/LAN/global filters, then verifies absence.
    [[nodiscard]] virtual bool removeOwnedPolicy() noexcept = 0;
    // Open mode removes ALL exactly owned BLOCKs, including retained selective
    // roles, and stale direct PERMIT debt. Its observation/reset proof must use
    // the same full scope. Ordinary global/open recovery preserves selectors;
    // owner Stop, terminal release and uninstall authorize full cleanup.
    // Positively observed current permits and independent endpoint leases
    // survive; tunnel interfaces/routes are never touched here.
    [[nodiscard]] virtual bool removeOwnedBlocksForOwnerRelease() noexcept
    { return removeOwnedBlocks(); }
    [[nodiscard]] virtual bool removeOwnedBlocks() noexcept
    { return removeOwnedPolicy(); }
    // Bootstrap has not authenticated the durable selector configuration yet.
    // Opening the global guard cannot revoke those independent BLOCK roles.
    [[nodiscard]] virtual bool removeOwnedGlobalBlocks() noexcept { return false; }
    // A recovered network journal is exact authority for this leg's selectors.
    [[nodiscard]] virtual bool retireRoutingRulesForTunnel(std::uint64_t) noexcept { return true; }
    // The proof covers exactly the remover's global-only scope. Selected
    // BLOCK roles may remain and never make this proof a full release proof.
    [[nodiscard]] virtual bool observeOwnedGlobalBlocksAbsent() noexcept { return false; }
    // Separate from reconcileAtomically: open mode must never merge retained
    // protection or arm a lifetime transition barrier, even during recovery.
    [[nodiscard]] virtual bool prepareOpenPolicy(bool createIfAbsent) noexcept
    { (void)createIfAbsent; return removeOwnedBlocks(); }
    [[nodiscard]] virtual bool prepareGlobalOpenPolicy(bool createIfAbsent) noexcept
    { (void)createIfAbsent; return removeOwnedGlobalBlocks() && observeOwnedGlobalBlocksAbsent(); }
    [[nodiscard]] virtual bool observeOwnedBlocksAbsent() noexcept
    {
        const auto observed = observeProtectionPolicy();
        return observed == WindowsWfpProtectionObservation::Absent ||
            observed == WindowsWfpProtectionObservation::OwnedOpen;
    }
    [[nodiscard]] virtual WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept
    {
        const auto observed = observeProtectionPolicy();
        if (observed == WindowsWfpProtectionObservation::Protected) return WindowsWfpOwnedBlockObservation::Present;
        if (observed == WindowsWfpProtectionObservation::Absent || observed == WindowsWfpProtectionObservation::OwnedOpen)
            return WindowsWfpOwnedBlockObservation::Absent;
        return WindowsWfpOwnedBlockObservation::Unknown;
    }
    [[nodiscard]] virtual std::string_view protectionConflictReason() noexcept { return {}; }
    // Recovery reads may retire obsolete direct actions in the exact owned
    // namespace before interpreting retained policy; unknown tags are not intent.
    [[nodiscard]] virtual std::optional<std::vector<WireGuardIpPrefix>>
    retainedLanRoutes() noexcept { return std::nullopt; }
    [[nodiscard]] virtual bool releaseLanPolicy() noexcept { return false; }
    [[nodiscard]] virtual WindowsWfpProtectionObservation observeProtectionPolicy() noexcept
    { return WindowsWfpProtectionObservation::Unknown; }
    [[nodiscard]] virtual std::optional<bool> inversePolicyPresent() noexcept { return std::nullopt; }

    virtual ~IWindowsWfpNativeApi() = default;
    [[nodiscard]] virtual bool setLanDns(const std::optional<WindowsLanDnsBinding>& binding) noexcept
    { return !binding; }
};

// Isolated host boundary for the exact-owned BLOCK absence readback only.
// Production construction never supplies this seam and always uses BFE.
class IWindowsWfpOwnedBlockProof {
public:
    [[nodiscard]] virtual WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept = 0;
    // Host scheduling barrier, called after the real State mutex try-lock
    // misses. This callback must never wait or mutate native state.
    virtual void cleanupLeaseContended() noexcept {}
    virtual ~IWindowsWfpOwnedBlockProof() = default;
};

// Native inventory and projection boundary for an isolated coexistence test.
// Production reads the network and publishes through the WFP engine directly.
class IWindowsWfpCoexistenceTestApi : public IWindowsWfpOwnedBlockProof {
public:
    [[nodiscard]] virtual WindowsForeignVpnInventoryError refreshCoexistence(
        const WindowsWfpGuardDesiredState&) noexcept = 0;
    [[nodiscard]] virtual bool releaseGlobalBlocks() noexcept = 0;
    [[nodiscard]] virtual bool applyProjection(const WindowsWfpGuardDesiredState&) noexcept = 0;
};

class WindowsSystemWfpNativeApi final
    : public IWindowsWfpNativeApi {
public:
    [[nodiscard]] bool supportsStandbyProbeGuard() const noexcept override;
    [[nodiscard]] bool installStandbyProbeGuard(std::uint64_t interfaceLuid,
        std::span<const WireGuardIpAddress> dnsServers) noexcept override;
    [[nodiscard]] bool observeStandbyProbeGuard(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] bool removeStandbyProbeGuard(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] bool reconcileTunnelDnsProtection(
        std::span<const WindowsWfpGuardTunnel>) noexcept override;
    [[nodiscard]] bool observeTunnelDnsProtection(
        std::span<const WindowsWfpGuardTunnel>) noexcept override;
    [[nodiscard]] bool reconcileTunnelIpv6Protection(std::span<const WindowsWfpGuardTunnel>,
        std::span<const std::uint64_t> limitedPayloads) noexcept override;
    [[nodiscard]] bool observeTunnelIpv6Protection() noexcept override;
    [[nodiscard]] bool setLanDns(const std::optional<WindowsLanDnsBinding>&) noexcept override;
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> applicationIdForExecutable(
        std::string_view) noexcept override;
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> applicationIdForLiveExecutable(
        std::string_view) noexcept override;
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> currentApplicationId() noexcept override;
    explicit WindowsSystemWfpNativeApi(
        std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids = {}, bool persistentProtectionRequested = false);
    // No native subscriptions or filters are created by isolated host tests.
    explicit WindowsSystemWfpNativeApi(std::shared_ptr<IWindowsWfpOwnedBlockProof> isolatedProof);
    void refreshIsolatedCoexistence() noexcept;
    ~WindowsSystemWfpNativeApi() override;
    [[nodiscard]] bool setDirectLanChoice(
        const std::optional<WireGuardEndpoint>& endpoint, bool choiceUnavailable = false) noexcept override;
    [[nodiscard]] bool removeOwnedBlocksForOwnerRelease() noexcept override;
    // No State allocation, notification subscription/destruction, wrapper or
    // State lease. Only exact-owned BLOCK deletion and fresh absence proof;
    // its BFE writer acquisition uses a 500 ms timeout.
    [[nodiscard]] static bool removeOwnedBlocksForIndependentOwnerRelease() noexcept;
    void interruptBlockingOpenOnly() noexcept override;
    void deferBootstrapAuthorityReconciliation(bool) noexcept override;
    [[nodiscard]] bool retireStoppedOwnerReleaseAfterCleanup() noexcept override;
    [[nodiscard]] bool resetBlockingInterruptionAfterCleanup() noexcept override;
    [[nodiscard]] bool retireAndResetStoppedOwnerReleaseAfterCleanup() noexcept override;
    [[nodiscard]] bool setProtectionPersistence(bool persistent) noexcept override;
    [[nodiscard]] bool setSessionOnlyPolicyLifetime(bool sessionOnly) noexcept override;
    [[nodiscard]] bool reconcileAtomically(
        const WindowsWfpGuardDesiredState& desired,
        bool createIfAbsent = true) noexcept override;
    [[nodiscard]] bool reconcileAuthorizedSelectorPolicyAtomically(
        const WindowsWfpGuardDesiredState& desired, bool createIfAbsent = true) noexcept override;
    [[nodiscard]] bool updateRoutingRulesAtomically(WindowsWfpGuardTunnel) noexcept override;

    [[nodiscard]] bool observeExactly(
        const WindowsWfpGuardDesiredState& desired) noexcept override;
    [[nodiscard]] WindowsWfpPolicyObservation observeExactlyState(
        const WindowsWfpGuardDesiredState& desired) noexcept override;

    [[nodiscard]] bool disableGlobally() noexcept override;
    [[nodiscard]] bool removeOwnedPolicy() noexcept override;
    [[nodiscard]] bool removeOwnedBlocks() noexcept override;
    [[nodiscard]] bool removeOwnedGlobalBlocks() noexcept override;
    [[nodiscard]] bool retireRoutingRulesForTunnel(std::uint64_t) noexcept override;
    [[nodiscard]] bool observeOwnedGlobalBlocksAbsent() noexcept override;
    [[nodiscard]] bool prepareOpenPolicy(bool createIfAbsent) noexcept override;
    [[nodiscard]] bool prepareGlobalOpenPolicy(bool createIfAbsent) noexcept override;
    [[nodiscard]] bool observeOwnedBlocksAbsent() noexcept override;
    [[nodiscard]] WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override;
    [[nodiscard]] std::string_view protectionConflictReason() noexcept override;
    [[nodiscard]] std::optional<std::vector<WireGuardIpPrefix>>
    retainedLanRoutes() noexcept override;
    [[nodiscard]] bool releaseLanPolicy() noexcept override;
    [[nodiscard]] WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override;
    [[nodiscard]] std::optional<bool> inversePolicyPresent() noexcept override;
    [[nodiscard]] bool observeInverseProtection(std::span<const WireGuardIpPrefix> requiredPrefixes = {}) noexcept;
    [[nodiscard]] bool recognizeOwnedPolicyForRemoval() noexcept;
private:
    [[nodiscard]] bool completeStoppedOwnerReleaseAfterCleanup(bool resetInterruption) noexcept;
    [[nodiscard]] bool prepareOpenPolicyInScope(bool createIfAbsent, bool includeRetainedSplit) noexcept;
    struct State;
    std::unique_ptr<State> state_;
};

[[nodiscard]] bool removeWindowsWfpOwnedPolicy(
    IWindowsWfpNativeApi& nativeApi) noexcept;

class IWindowsManagedAwgEndpointPermit {
public:
    [[nodiscard]] virtual std::optional<std::string> inspectApplicationId(
        const std::filesystem::path&, std::string_view) noexcept = 0;
    [[nodiscard]] virtual std::optional<std::string> applicationIdDigest() noexcept = 0;
    [[nodiscard]] virtual bool arm(const std::filesystem::path& pinnedHelper,
        std::string_view helperSha256, const WireGuardEndpoint&,
        std::uint64_t generation, std::string_view operationId) noexcept = 0;
    [[nodiscard]] virtual bool armForRoutingRules(const std::filesystem::path& pinnedHelper,
        std::string_view helperSha256, const WireGuardEndpoint& endpoint,
        std::uint64_t generation, std::string_view operationId) noexcept
    { return arm(pinnedHelper, helperSha256, endpoint, generation, operationId); }
    [[nodiscard]] virtual bool observe() noexcept = 0;
    [[nodiscard]] virtual bool remove() noexcept = 0;
    virtual ~IWindowsManagedAwgEndpointPermit() = default;
};

// Dynamic-session endpoint filter on the existing guard sublayer. The permit
// ensures its persistent metadata independently of protection mode; only the
// exact endpoint filter and its unique provider have dynamic lifetime. It is
// registered by exact bytes with the guard, never a new persistent role.
// A deliberately narrow native seam: tests supply isolated in-memory BFE
// sessions while the permit retains its production path/hash/file-pin policy.
class IWindowsManagedAwgEndpointNativeApi {
public:
    [[nodiscard]] virtual DWORD applicationId(const std::filesystem::path&,
        std::vector<std::uint8_t>&) noexcept = 0;
    [[nodiscard]] virtual DWORD createGuid(GUID&) noexcept = 0;
    [[nodiscard]] virtual DWORD openMetadataEngine(HANDLE&) noexcept = 0;
    [[nodiscard]] virtual DWORD openDynamicEngine(HANDLE&) noexcept = 0;
    [[nodiscard]] virtual DWORD closeEngine(HANDLE) noexcept = 0;
    [[nodiscard]] virtual DWORD begin(HANDLE) noexcept = 0;
    [[nodiscard]] virtual DWORD addProvider(HANDLE, const FWPM_PROVIDER0&,
        PSECURITY_DESCRIPTOR) noexcept = 0;
    [[nodiscard]] virtual DWORD addSubLayer(HANDLE, const FWPM_SUBLAYER0&,
        PSECURITY_DESCRIPTOR) noexcept = 0;
    [[nodiscard]] virtual DWORD addFilter(HANDLE, const FWPM_FILTER0&,
        PSECURITY_DESCRIPTOR) noexcept = 0;
    [[nodiscard]] virtual DWORD commit(HANDLE) noexcept = 0;
    virtual void abort(HANDLE) noexcept = 0;
    // The callback borrows the returned object only for this call. A successful
    // native read with a missing/mismatched object remains a separate proof error.
    [[nodiscard]] virtual DWORD readFilter(HANDLE, const GUID&,
        const std::function<void(const FWPM_FILTER0*)>&) noexcept = 0;
    [[nodiscard]] virtual DWORD readProvider(HANDLE, const GUID&,
        const std::function<void(const FWPM_PROVIDER0*)>&) noexcept = 0;
    [[nodiscard]] virtual DWORD readSubLayer(HANDLE, const GUID&,
        const std::function<void(const FWPM_SUBLAYER0*)>&) noexcept = 0;
    virtual ~IWindowsManagedAwgEndpointNativeApi() = default;
};

class WindowsManagedAwgEndpointPermit final : public IWindowsManagedAwgEndpointPermit {
public:
    WindowsManagedAwgEndpointPermit();
    explicit WindowsManagedAwgEndpointPermit(std::shared_ptr<IWindowsManagedAwgEndpointNativeApi>);
    ~WindowsManagedAwgEndpointPermit() override;
    [[nodiscard]] std::optional<std::string> inspectApplicationId(
        const std::filesystem::path&, std::string_view) noexcept override;
    [[nodiscard]] std::optional<std::string> applicationIdDigest() noexcept override;
    [[nodiscard]] bool arm(const std::filesystem::path&, std::string_view,
        const WireGuardEndpoint&, std::uint64_t, std::string_view) noexcept override;
    [[nodiscard]] bool armForRoutingRules(const std::filesystem::path&, std::string_view,
        const WireGuardEndpoint&, std::uint64_t, std::string_view) noexcept override;
    [[nodiscard]] bool observe() noexcept override;
    [[nodiscard]] bool remove() noexcept override;
private:
    struct State;
    std::unique_ptr<State> state_;
    [[nodiscard]] bool armAtPriority(const std::filesystem::path&, std::string_view,
        const WireGuardEndpoint&, std::uint64_t, std::string_view, std::uint8_t) noexcept;
};

// Shadowsocks uses TCP and UDP. WireGuard uses UDP. These dynamic permits are
// restricted to one pinned Xray application, physical underlay and peer tuple.
// The response pair is ALE_AUTH_CONNECT reauthorization, not unsolicited input.
[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>>
makeWindowsWfpXrayEndpointPermits(const WireGuardEndpoint& endpoint,
    std::uint64_t underlayLuid, std::span<const std::uint8_t> applicationId,
    SplitTunnelMode directMode = SplitTunnelMode::Off,
    std::span<const std::uint8_t> serviceIdentity = {}, bool udpOnly = false);

[[nodiscard]] std::vector<WindowsWfpGuardFilter> makeWindowsWfpXrayLanBlocks(
    std::uint64_t underlayLuid, std::span<const WindowsRoutingRuleBlock> blocks,
    std::span<const std::uint8_t> xrayApplicationId = {}, std::span<const std::uint8_t> serviceIdentity = {});

class IWindowsXrayEndpointPermit {
public:
    [[nodiscard]] virtual bool arm(const std::filesystem::path& executable,
        std::string_view expectedSha256, const WireGuardEndpoint& endpoint,
        std::uint64_t underlayLuid, SplitTunnelMode directMode = SplitTunnelMode::Off) noexcept = 0;
    [[nodiscard]] virtual bool armUdp(const std::filesystem::path&,
        std::string_view, const WireGuardEndpoint&, std::uint64_t, SplitTunnelMode) noexcept
    { return false; }
    [[nodiscard]] virtual bool observe() noexcept = 0;
    [[nodiscard]] virtual bool setLanRoutingBlocks(std::uint64_t,
        std::span<const WindowsRoutingRuleBlock> blocks, bool = false) noexcept { return blocks.empty(); }
    [[nodiscard]] virtual bool remove() noexcept = 0;
    virtual ~IWindowsXrayEndpointPermit() = default;
};

class WindowsXrayEndpointPermit final : public IWindowsXrayEndpointPermit {
public:
    WindowsXrayEndpointPermit();
    ~WindowsXrayEndpointPermit() override;
    [[nodiscard]] bool arm(const std::filesystem::path&, std::string_view,
        const WireGuardEndpoint&, std::uint64_t, SplitTunnelMode directMode = SplitTunnelMode::Off) noexcept override;
    [[nodiscard]] bool armUdp(const std::filesystem::path&, std::string_view,
        const WireGuardEndpoint&, std::uint64_t, SplitTunnelMode) noexcept override;
    [[nodiscard]] bool observe() noexcept override;
    [[nodiscard]] bool setLanRoutingBlocks(std::uint64_t,
        std::span<const WindowsRoutingRuleBlock>, bool = false) noexcept override;
    [[nodiscard]] bool remove() noexcept override;
private:
    [[nodiscard]] bool armInternal(const std::filesystem::path&, std::string_view,
        const WireGuardEndpoint&, std::uint64_t, SplitTunnelMode, bool udpOnly) noexcept;
    struct State;
    std::unique_ptr<State> state_;
};

class WindowsWireGuardWfpLeakGuard final
    : public IWindowsWireGuardLeakGuard {
public:
    [[nodiscard]] bool setDirectLanChoice(
        const std::optional<WireGuardEndpoint>& endpoint, bool choiceUnavailable = false) override;
    [[nodiscard]] bool setLanDns(const std::optional<WindowsLanDnsBinding>&) noexcept;
    [[nodiscard]] bool blockingProtectionRequested() const noexcept override
    { return blockingEnabled() && !selectivePolicyActive(); }
    explicit WindowsWireGuardWfpLeakGuard(
        std::shared_ptr<IWindowsWfpNativeApi> nativeApi);

    [[nodiscard]] bool install(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool install(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointTcp) override;

    [[nodiscard]] bool remove(
        std::uint64_t interfaceLuid) noexcept override;

    [[nodiscard]] bool observe(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;

    [[nodiscard]] bool installEndpointOnly(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint,
        bool endpointTcp = false) override;
    [[nodiscard]] bool installWireGuardStandbyTransport(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, std::uint64_t underlayLuid) override;

    [[nodiscard]] bool observeEndpointOnly(
        std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint,
        bool endpointTcp = false) override;

    [[nodiscard]] std::size_t tunnelCount() const noexcept override;

    // Stop blocking. Only an explicit user-level kill-switch teardown may call
    // this; removing the last tunnel must not.
    [[nodiscard]] bool disableGlobalGuard() noexcept override;
    // Coordinator-only block-first resume/recovery. Reuses existing global
    // roles and retains LAN obligations; success requires fresh readback.
    [[nodiscard]] bool armAndObserveGlobalGuard() noexcept;
    [[nodiscard]] bool setProtectionPersistence(bool persistent) noexcept;
    [[nodiscard]] bool setBlockingEnabled(bool enabled) noexcept;
    [[nodiscard]] bool setBlockingEnabled(bool enabled, bool sessionOnly) noexcept;
    // Before inverse-policy restore, native selective roles may outlive this
    // wrapper. Ordinary open-mode cleanup must preserve them until an atomic
    // authenticated selector publication or explicit owner Stop.
    void deferSelectivePolicyRestoration() noexcept;
    // Unreadable journal/Stop authority freezes ordinary native effects,
    // including cleanup caused by unwinding runtime owners. Authenticated
    // reconciliation or an explicit terminal Stop clears this barrier.
    void deferBootstrapAuthorityReconciliation(bool blocked) noexcept;
    // Only the authenticated bootstrap/recovery journal may supply this
    // fallback before the selector restore chooses Q or a global policy.
    void setBootstrapGlobalProtectionRequested(bool requested) noexcept;
    [[nodiscard]] bool setBootstrapGlobalProtectionRequested(bool requested, bool persistent) noexcept;
    [[nodiscard]] bool setBootstrapGlobalProtectionRequested(bool requested, bool persistent, bool sessionOnly) noexcept;
    void completeSelectivePolicyRestoration() noexcept;
    // After bounded startup retries, optional BFE unavailability grants no
    // blocking authority and must not prevent NoBlocking engines from running.
    // Refuses to defer any positively confirmed owned BLOCK debt.
    [[nodiscard]] bool deferUnconfirmedOpenPolicyInspection() noexcept;
    [[nodiscard]] bool openPolicyInspectionDeferred() const noexcept;
    // `release` uses a separate native instance. It runs outside mutex_, so a
    // slow BFE RPC cannot block live engine health. Mode enable is fenced until
    // this open-only sweep finishes, before it can publish any new BLOCK.
    [[nodiscard]] bool retryDeferredOpenPolicyInspection(const std::function<bool()>& release) noexcept;
    // Old arms remain fenced until explicit Stop proves full engine cleanup
    // and resetBlockingInterruptionAfterCleanup obtains both mutation leases.
    void interruptBlockingOpenOnly() noexcept;
    [[nodiscard]] bool resetBlockingInterruptionAfterCleanup() noexcept;
    // A completed Stop keeps cached selectors inert even after native reset.
    // Only a durably admitted new Connect may restore their authority.
    [[nodiscard]] bool beginConnectionProtection() noexcept;
    // Restore a durable Stop before selector restoration on service startup.
    // Selector configuration can be cached while its native BLOCK stays off.
    void stopConnectionProtection() noexcept;
    // Preference staging may cross a stopped connection's cleanup debt; it
    // must publish no native selectors until a new Connect proves cleanup.
    [[nodiscard]] bool connectionProtectionStopped() const noexcept
    { return selectivePolicyStopped_.load(std::memory_order_acquire); }
    // Cache an explicit owner preference under the coordinator lease without
    // reconciling filters, routes or DNS, even while old tunnel cleanup is owed.
    [[nodiscard]] bool stageDormantPolicy(const SplitTunnelPolicy&,
        const std::vector<WireGuardIpPrefix>& learned);
    [[nodiscard]] bool blockingEnabled() const noexcept;
    [[nodiscard]] std::string_view protectionConflictReason() noexcept;
    // Coordinator-only escape after a failed Normal operation: unlike normal
    // teardown, journal debt cannot prevent removing our exactly owned block.
    [[nodiscard]] bool releaseFailedNormalPolicy() noexcept;
    [[nodiscard]] WindowsWfpProtectionObservation observeProtectionPolicy() noexcept;
    [[nodiscard]] std::optional<bool> inversePolicyPresent() noexcept;
    [[nodiscard]] bool observeInverseProtection() noexcept;
    [[nodiscard]] bool supportsStandbyProbeGuard() const noexcept override
    { return nativeApi_->supportsStandbyProbeGuard(); }
    [[nodiscard]] bool installStandbyProbeGuard(std::uint64_t interfaceLuid,
        std::span<const WireGuardIpAddress> dnsServers) noexcept override
    { return nativeApi_->installStandbyProbeGuard(interfaceLuid, dnsServers); }
    [[nodiscard]] bool observeStandbyProbeGuard(std::uint64_t interfaceLuid) noexcept override
    { return nativeApi_->observeStandbyProbeGuard(interfaceLuid); }
    [[nodiscard]] bool removeStandbyProbeGuard(std::uint64_t interfaceLuid) noexcept override
    { return nativeApi_->removeStandbyProbeGuard(interfaceLuid); }
    [[nodiscard]] bool installAgentManagedTunnel(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool observeAgentManagedTunnel(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool setSessionIpv6Protection(std::uint64_t interfaceLuid, bool limited) noexcept override;
    [[nodiscard]] bool observeSessionIpv6Protection() noexcept override;
    [[nodiscard]] bool installAgentManagedEndpointOnly(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool observeAgentManagedEndpointOnly(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override;
    [[nodiscard]] bool installLan(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        const std::vector<WireGuardIpPrefix>& routes,
        bool endpointTcp, bool endpointOnly = false, bool viaPrimary = false) override;
    [[nodiscard]] bool observeLan(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        const std::vector<WireGuardIpPrefix>& routes,
        bool endpointTcp, bool endpointOnly = false, bool viaPrimary = false) override;
    [[nodiscard]] std::optional<std::vector<WireGuardIpPrefix>>
    retainedLanRoutes() noexcept override;
    [[nodiscard]] bool releaseLanPolicy() noexcept override;
    [[nodiscard]] bool setBypass(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& prefixes) override;
    [[nodiscard]] bool setRoutingRules(std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& direct, const std::vector<WireGuardIpPrefix>& proxy,
        const std::vector<WindowsRoutingRuleBlock>& block, std::uint64_t directUnderlayLuid = 0U,
        bool active = true, bool lanAccess = false) override;
    [[nodiscard]] bool routingRulesPublicationStopped() const noexcept override
    { return connectionProtectionStopped() || blockingInterrupted_.load(std::memory_order_acquire); }
    [[nodiscard]] bool updateRoutingRules(std::uint64_t, const std::vector<WireGuardIpPrefix>& direct,
        const std::vector<WireGuardIpPrefix>& proxy, const std::vector<WindowsRoutingRuleBlock>& block,
        std::uint64_t underlay, bool lan) override;
    [[nodiscard]] bool retireRoutingRulesForStop(std::uint64_t interfaceLuid) noexcept override;
    [[nodiscard]] bool setInversePolicy(bool enabled,
        const std::vector<WireGuardIpPrefix>& prefixes) override;
    [[nodiscard]] bool setApplicationPolicy(SplitTunnelMode mode,
        const std::vector<std::string>& executables);
    // Keep the VPN-only union installed until the capture engine has prepared
    // both roles. The callback commits authority before releasing protection.
    using LiveApplicationProtectionApply = std::function<LocalAgentError(
        const std::function<bool()>& installFinal, const std::function<bool()>& restoreUnion)>;
    [[nodiscard]] LocalAgentError withLiveApplicationProtection(const SplitTunnelPolicy& previous,
        const SplitTunnelPolicy& next, const LiveApplicationProtectionApply& apply) noexcept;

    [[nodiscard]] std::vector<WindowsWfpGuardTunnel>
    tunnels() const;

private:
    [[nodiscard]] bool selectivePolicyConfigured() const noexcept
    { return inverseMode_.load(std::memory_order_acquire) ||
        applicationsMode_.load(std::memory_order_acquire) != SplitTunnelMode::Off; }
    [[nodiscard]] bool selectivePolicyActive() const noexcept
    { return !selectivePolicyStopped_.load(std::memory_order_acquire) &&
        selectivePolicyConfigured(); }
    [[nodiscard]] bool installAgentManaged(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointOnly);
    [[nodiscard]] bool installEndpointOnlyInternal(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointTcp, std::uint64_t underlayLuid,
        std::vector<std::uint8_t> applicationId);
    [[nodiscard]] bool observeAgentManaged(std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint, bool endpointOnly);
    [[nodiscard]] bool applyDesiredLocked(const WindowsWfpGuardDesiredState& desired,
        bool createIfAbsent = true) noexcept;
    [[nodiscard]] bool observeDesiredLocked(const WindowsWfpGuardDesiredState& desired,
        bool observeLiveTunnelDns = false) noexcept;
    [[nodiscard]] std::span<const WindowsWfpGuardTunnel> tunnelDnsProtectionTunnelsLocked(
        std::span<const WindowsWfpGuardTunnel> tunnels) const noexcept;
    [[nodiscard]] bool observeOpenLocked() noexcept;
    [[nodiscard]] bool releaseOpenPolicyLocked(bool prepare = false, bool createIfAbsent = false) noexcept;
    [[nodiscard]] bool releaseBootstrapGlobalPolicyLocked() noexcept;
    std::shared_ptr<IWindowsWfpNativeApi> nativeApi_;
    mutable std::mutex mutex_;
    std::mutex openInspectionModeMutex_;
    std::vector<WindowsWfpGuardTunnel> tunnels_;
    std::vector<std::uint64_t> ipv6LimitedPayloads_;
    // A selector transaction can commit before independent DNS withdrawal
    // fails. Its retry must finish DNS reconciliation even with unchanged mode.
    bool tunnelDnsReconciliationPending_{false};
    bool globalGuardEnabled_{false};
    // A proof belongs to this guard lifetime. Enabling blocking or starting a
    // native policy mutation invalidates it; read-only open-mode ticks reuse it.
    bool openPolicyProven_{false};
    bool ownedBlockDebtConfirmed_{false};
    bool openPolicyInspectionDeferred_{false};
    std::optional<WindowsWfpGuardDesiredState> lastObservedDesired_;
    std::atomic<bool> blockingEnabled_{true};
    std::atomic<bool> blockingInterrupted_{false};
    // A newer lock-free Stop must never be cleared by an older cleanup wait.
    std::atomic<std::uint64_t> blockingInterruptionEpoch_{0U};
    std::atomic<unsigned> blockingInterruptionsInFlight_{0U};
    std::atomic<bool> selectivePolicyStopped_{false};
    // Only an explicit dormant preference may authorize retiring old selector
    // PERMIT metadata at the next cleanup-proved, durable Connect.
    bool dormantPolicyStaged_{false};
    std::atomic<bool> selectivePolicyRestorationPending_{false};
    std::atomic<bool> bootstrapAuthorityReconciliationDeferred_{false};
    std::atomic<bool> inverseMode_{false};
    std::vector<WireGuardIpPrefix> inversePrefixes_;
    std::atomic<SplitTunnelMode> applicationsMode_{SplitTunnelMode::Off};
    std::vector<std::vector<std::uint8_t>> applications_;
    std::optional<SplitTunnelMode> pendingApplicationsMode_;
    std::vector<std::vector<std::uint8_t>> pendingApplications_;
};

} // namespace devour::agent

#endif
