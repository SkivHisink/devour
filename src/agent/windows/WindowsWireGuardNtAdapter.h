#pragma once

#ifdef _WIN32

#include "agent/LocalAgentContract.h"
#include "agent/VpnAdapter.h"
#include "agent/WireGuardConfiguration.h"
#include "agent/windows/WindowsWireGuardEndpointResolver.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

struct WindowsWireGuardNetworkPlan;

inline constexpr std::uint64_t WindowsOpenVpnLanBootstrapLuid =
    (std::numeric_limits<std::uint64_t>::max)() - 4U;

inline constexpr std::size_t WireGuardNtGuidBytes = 16U;

// Real adapter generations plus four lifetime userspace endpoint leases,
// the LAN bootstrap and bounded legacy recovery obligations.
inline constexpr std::size_t MaximumWindowsWireGuardNetworkLegs =
    24U;
static_assert(MaximumWindowsWireGuardNetworkLegs >= MaximumWireGuardTunnelLegs);

struct WindowsWireGuardNtLibraryConfiguration {
    std::filesystem::path dllPath;
    std::string expectedSha256;
};

[[nodiscard]] bool isValidWindowsWireGuardNtLibraryConfiguration(
    const WindowsWireGuardNtLibraryConfiguration& configuration) noexcept;

class WireGuardNtConfigurationBuffer final {
public:
    WireGuardNtConfigurationBuffer() = default;
    WireGuardNtConfigurationBuffer(std::byte* data, std::size_t size) noexcept;

    WireGuardNtConfigurationBuffer(const WireGuardNtConfigurationBuffer&) =
        delete;
    WireGuardNtConfigurationBuffer& operator=(
        const WireGuardNtConfigurationBuffer&) = delete;

    WireGuardNtConfigurationBuffer(
        WireGuardNtConfigurationBuffer&& other) noexcept;
    WireGuardNtConfigurationBuffer& operator=(
        WireGuardNtConfigurationBuffer&& other) noexcept;

    ~WireGuardNtConfigurationBuffer();

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept;

    [[nodiscard]] bool empty() const noexcept;

private:
    void reset() noexcept;

    std::byte* data_{nullptr};
    std::size_t size_{0U};
};

[[nodiscard]] std::optional<WireGuardNtConfigurationBuffer>
packWireGuardNtConfiguration(
    const WireGuardConfiguration& configuration) noexcept;

using WireGuardNtAdapterHandle = void*;

enum class WindowsWireGuardAdapterOpenStatus {
    Opened,
    NotFound,
    Failure,
};

struct WindowsWireGuardAdapterOpenResult {
    WireGuardNtAdapterHandle adapter{nullptr};
    WindowsWireGuardAdapterOpenStatus status{
        WindowsWireGuardAdapterOpenStatus::Failure};

    [[nodiscard]] bool opened() const noexcept
    {
        return adapter != nullptr &&
               status == WindowsWireGuardAdapterOpenStatus::Opened;
    }
};

struct WireGuardNtPeerStatistics {
    std::uint64_t txBytes{0U};
    std::uint64_t rxBytes{0U};
    std::uint64_t lastHandshakeWindowsFileTime{0U};

    [[nodiscard]] bool operator==(
        const WireGuardNtPeerStatistics&) const noexcept = default;
};

[[nodiscard]] std::optional<WireGuardNtPeerStatistics>
parseWireGuardNtPeerStatistics(
    std::span<const std::uint8_t> configuration) noexcept;

// Native driver identity from the NET devnode, never the user-renamable alias.
[[nodiscard]] bool windowsWireGuardNtDriverIdentity(
    std::wstring_view service, std::wstring_view hardwareId) noexcept;

class IWindowsWireGuardNtApi {
public:
    [[nodiscard]] virtual bool available() const noexcept = 0;

    // Read-only checks run before any library open/create call. Unknown
    // inventory must not authorize recovery or a shared driver upgrade.
    [[nodiscard]] virtual std::optional<bool> adapterExists(std::wstring_view)
    { return true; }
    [[nodiscard]] virtual VpnAdapterError creationPreflight()
    { return VpnAdapterError::None; }
    [[nodiscard]] virtual VpnAdapterError lastCreationError()
    { return creationPreflight(); }
    [[nodiscard]] virtual bool adapterOperationsPending() const noexcept { return false; }
    // Only this exact adapter's overdue DOWN authorizes policy retirement
    // while its native handle is still worker-owned. Unrelated PnP work does not.
    [[nodiscard]] virtual bool adapterStateOperationPending(WireGuardNtAdapterHandle) const noexcept
    { return false; }

    [[nodiscard]] virtual WireGuardNtAdapterHandle createAdapter(
        std::wstring_view name,
        std::wstring_view tunnelType,
        const std::array<std::uint8_t, WireGuardNtGuidBytes>&
            requestedGuid) = 0;

    [[nodiscard]] virtual WindowsWireGuardAdapterOpenResult openAdapter(
        std::wstring_view name) = 0;

    virtual void closeAdapter(WireGuardNtAdapterHandle adapter) noexcept = 0;

    [[nodiscard]] virtual std::optional<std::uint64_t> adapterLuid(
        WireGuardNtAdapterHandle adapter) = 0;

    [[nodiscard]] virtual bool setConfiguration(
        WireGuardNtAdapterHandle adapter,
        std::span<const std::uint8_t> configuration) = 0;

    [[nodiscard]] virtual bool setState(WireGuardNtAdapterHandle adapter,
                                        bool up) = 0;

    [[nodiscard]] virtual std::optional<bool> state(
        WireGuardNtAdapterHandle adapter) = 0;

    [[nodiscard]] virtual std::optional<WireGuardNtPeerStatistics>
    peerStatistics(WireGuardNtAdapterHandle adapter) = 0;

    virtual ~IWindowsWireGuardNtApi() = default;
};

class WindowsWireGuardNtLibrary final : public IWindowsWireGuardNtApi {
public:
    explicit WindowsWireGuardNtLibrary(
        WindowsWireGuardNtLibraryConfiguration configuration);

    WindowsWireGuardNtLibrary(const WindowsWireGuardNtLibrary&) = delete;
    WindowsWireGuardNtLibrary& operator=(const WindowsWireGuardNtLibrary&) =
        delete;

    ~WindowsWireGuardNtLibrary() override;

    [[nodiscard]] bool available() const noexcept override;
    [[nodiscard]] std::optional<bool> adapterExists(std::wstring_view name) override;
    [[nodiscard]] VpnAdapterError creationPreflight() override;
    [[nodiscard]] VpnAdapterError lastCreationError() override;
    [[nodiscard]] bool adapterOperationsPending() const noexcept override;
    [[nodiscard]] bool adapterStateOperationPending(WireGuardNtAdapterHandle) const noexcept override;

    [[nodiscard]] WireGuardNtAdapterHandle createAdapter(
        std::wstring_view name,
        std::wstring_view tunnelType,
        const std::array<std::uint8_t, WireGuardNtGuidBytes>& requestedGuid)
        override;

    [[nodiscard]] WindowsWireGuardAdapterOpenResult openAdapter(
        std::wstring_view name) override;

    void closeAdapter(WireGuardNtAdapterHandle adapter) noexcept override;

    [[nodiscard]] std::optional<std::uint64_t> adapterLuid(
        WireGuardNtAdapterHandle adapter) override;

    [[nodiscard]] bool setConfiguration(
        WireGuardNtAdapterHandle adapter,
        std::span<const std::uint8_t> configuration) override;

    [[nodiscard]] bool setState(WireGuardNtAdapterHandle adapter,
                                bool up) override;

    [[nodiscard]] std::optional<bool> state(
        WireGuardNtAdapterHandle adapter) override;

    [[nodiscard]] std::optional<WireGuardNtPeerStatistics> peerStatistics(
        WireGuardNtAdapterHandle adapter) override;

private:
    struct Functions;

    void* module_{nullptr};
    std::shared_ptr<Functions> functions_;
};

struct WindowsLanUnderlayRoute {
    std::uint64_t interfaceLuid{0U};
    WireGuardIpAddress destination;
    WireGuardIpAddress source;
    WireGuardIpAddress nextHop;
    std::uint32_t metric{0U};
    [[nodiscard]] bool operator==(const WindowsLanUnderlayRoute&) const noexcept = default;
};

class IWindowsWireGuardNetworkPolicy {
public:
    // Native payload adapters cannot apply an executable-based routing policy.
    [[nodiscard]] virtual bool nativePayloadPolicySupported() const noexcept { return false; }

    [[nodiscard]] virtual bool registerAgentManagedRecoveryEndpoint(
        std::uint64_t luid, const WireGuardConfiguration& configuration, bool, const std::array<std::uint8_t, 16U>&)
    { return registerAgentManagedEndpoint(luid, configuration.peer.endpoint); }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> unownedLegacyManagedRoute(std::uint64_t) const noexcept
    { return std::nullopt; }
    // Only a verified private helper may register its exact outer endpoint.
    // Backends without managed endpoint support must refuse activation.
    [[nodiscard]] virtual bool registerAgentManagedEndpoint(
        std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
    {
        (void)interfaceLuid;
        (void)endpoint;
        return false;
    }

    // All operations are fail-closed. A recovered durable generation blocks
    // prepare/commit/observe until its owner has called rollback, driven the
    // adapter down/closed, and called release. rollback/release must be
    // idempotent and safe even when the corresponding forward step was only
    // durably intended and did not complete.
    //
    // Installs the leak guard, endpoint exemption, interface addresses and MTU
    // without adding a default route.
    [[nodiscard]] virtual bool prepare(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) = 0;

    [[nodiscard]] virtual bool prepareStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>&
            excludedAdapterGuids)
    {
        (void)interfaceLuid;
        (void)configuration;
        (void)excludedAdapterGuids;
        return false;
    }

    [[nodiscard]] virtual bool prepareProbeStandby(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
    {
        (void)interfaceLuid; (void)configuration; (void)excludedAdapterGuids;
        return false;
    }

    [[nodiscard]] virtual bool prepareOwnedStandby(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
    { return prepareStandby(interfaceLuid, configuration, excludedAdapterGuids); }
    [[nodiscard]] virtual bool retireStandbyProbePayload(std::uint64_t,
        const WireGuardConfiguration&, const std::vector<std::array<std::uint8_t, 16U>>&) { return false; }

    // The fixed synthetic lease owns only a physical endpoint host route and
    // exact UDP/TCP endpoint permit for the entire child-process lifetime.
    [[nodiscard]] virtual bool prepareUserspaceEndpointLease(
        std::uint64_t leaseLuid, const WireGuardEndpoint& endpoint, bool endpointTcp,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
    {
        (void)leaseLuid; (void)endpoint; (void)endpointTcp; (void)excludedAdapterGuids;
        return false;
    }

    [[nodiscard]] virtual bool prepareUserspaceStandby(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
        std::uint64_t endpointLeaseLuid)
    {
        (void)interfaceLuid; (void)configuration; (void)endpointLeaseLuid;
        return false;
    }

    [[nodiscard]] virtual std::vector<std::uint64_t>
    userspaceEndpointLeaseInterfaceLuids(std::uint64_t leaseLuid) const noexcept
    { (void)leaseLuid; return {}; }

    // The Xray dispatcher can require exact LAN destinations to enter the
    // unchanged TUN even when a more specific physical route exists.
    [[nodiscard]] virtual VpnAdapterResult updateUserspaceCaptureRoutes(std::uint64_t,
        const std::vector<WireGuardIpPrefix>& routes) noexcept
    { return {.error = routes.empty() ? VpnAdapterError::None : VpnAdapterError::BackendUnavailable}; }

    // The observed physical interface held by the endpoint lifetime lease.
    // Callers must not infer it from a default route after a VPN has started.
    [[nodiscard]] virtual std::optional<std::uint64_t>
    userspaceEndpointLeaseUnderlayLuid(std::uint64_t leaseLuid) const noexcept
    { (void)leaseLuid; return std::nullopt; }

    // Before a fixed userspace TUN can be removed, retire its journaled
    // addresses/MTU as well as routes/DNS. Keep its guard, receipt and separate
    // endpoint lifetime lease until the exact child has stopped.
    [[nodiscard]] virtual bool prepareUserspaceAdapterRetirement(std::uint64_t interfaceLuid) noexcept
    { (void)interfaceLuid; return false; }

    [[nodiscard]] virtual bool promoteStandbyAdoptingAddresses(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration)
    {
        (void)interfaceLuid; (void)configuration;
        return false;
    }

    [[nodiscard]] virtual bool promoteStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration)
    {
        (void)interfaceLuid;
        (void)configuration;
        return false;
    }

    [[nodiscard]] virtual bool suspendActive(
        std::uint64_t interfaceLuid) noexcept
    {
        (void)interfaceLuid;
        return false;
    }

    [[nodiscard]] virtual bool resumeActive(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration)
    {
        (void)interfaceLuid;
        (void)configuration;
        return false;
    }

    [[nodiscard]] virtual bool observeStandby(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration)
    {
        (void)interfaceLuid;
        (void)configuration;
        return false;
    }

    // Userspace engines such as OpenVPN configure their negotiated address
    // before reporting ready. This path may journal and adopt only an exact
    // address positively observed by the concrete network API.
    [[nodiscard]] virtual bool prepareAdoptingAddresses(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration)
    {
        (void)interfaceLuid;
        (void)configuration;
        return false;
    }
    [[nodiscard]] virtual bool prepareAdoptingAddresses(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp)
    { return !endpointTcp && prepareAdoptingAddresses(interfaceLuid, configuration); }

    [[nodiscard]] virtual bool prepareLanAdoptingAddresses(
        std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration, bool endpointTcp,
        std::optional<WireGuardIpAddress> lanGateway = {}, bool viaPrimary = false)
    {
        (void)interfaceLuid; (void)configuration; (void)endpointTcp; (void)lanGateway; (void)viaPrimary; return false;
    }
    [[nodiscard]] virtual bool prepareLanPrimaryEndpoint(std::uint64_t bootstrapLuid,
        const WireGuardEndpoint& endpoint, const std::vector<WireGuardIpPrefix>& routes, bool endpointTcp)
    { (void)bootstrapLuid; (void)endpoint; (void)routes; (void)endpointTcp; return false; }
    [[nodiscard]] virtual std::optional<WindowsLanUnderlayRoute> prepareLanEndpoint(
        std::uint64_t bootstrapLuid, const WireGuardEndpoint& endpoint,
        const std::vector<WireGuardIpPrefix>& routes, bool endpointTcp,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
    {
        (void)bootstrapLuid; (void)endpoint; (void)routes; (void)endpointTcp;
        (void)excludedAdapterGuids; return std::nullopt;
    }
    [[nodiscard]] virtual bool commitLan(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp,
        std::optional<WireGuardIpAddress> lanGateway = {}, bool viaPrimary = false)
    {
        (void)interfaceLuid; (void)configuration; (void)endpointTcp; (void)lanGateway; (void)viaPrimary; return false;
    }

    // Adds the guarded IPv4/IPv6 routes and DNS policy after the adapter is up.
    [[nodiscard]] virtual bool commit(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) = 0;
    [[nodiscard]] virtual bool commit(std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration, bool endpointTcp)
    { return !endpointTcp && commit(interfaceLuid, configuration); }

    [[nodiscard]] virtual bool observe(
        std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) = 0;

    [[nodiscard]] virtual bool observeCurrent(std::uint64_t interfaceLuid) = 0;

    // Immutable copy of the durable payload projection, never the peer's
    // original AllowedIPs. Missing or unsettled policy grants no proof.
    [[nodiscard]] virtual std::shared_ptr<const WindowsWireGuardNetworkPlan> currentPayloadPlan(
        std::uint64_t) const noexcept { return {}; }

    // Removes routes and DNS while retaining the leak guard. Must be
    // idempotent even if commit did not complete.
    [[nodiscard]] virtual bool rollback(
        std::uint64_t interfaceLuid) noexcept = 0;

    // Removes the remaining guard/interface policy only after the adapter has
    // been driven down and closed. Must be idempotent even if prepare did not
    // complete.
    [[nodiscard]] virtual bool release(
        std::uint64_t interfaceLuid) noexcept = 0;

    // A userspace TUN can disappear with its contained process before service
    // recovery. Only a recovered durable leg and a positive missing-interface
    // observation may use this path; uncertainty must retain the guard/journal.
    [[nodiscard]] virtual bool releaseMissingInterface(
        std::uint64_t interfaceLuid) noexcept = 0;

    [[nodiscard]] virtual bool journalHealthy() const noexcept = 0;

    // Whether a leg survived a previous process. NOT the gate for starting a
    // new tunnel: a leg whose teardown failed in THIS process is just as stale
    // and does not show up here. Ask instead whether every entry of
    // `pendingInterfaceLuids()` belongs to an instance you are still holding,
    // or has a separate positive endpoint-only retirement proof below.
    [[nodiscard]] virtual bool recoveryRequired() const noexcept = 0;

    // A stale in-process owner must not sweep adapter names after discovering
    // a replacement generation. Recovery needs a fresh authoritative policy.
    [[nodiscard]] virtual bool hasReplacementDebt() const noexcept
    {
        return false;
    }
    [[nodiscard]] virtual bool hasReplacementDebt(std::uint64_t interfaceLuid) const noexcept
    {
        (void)interfaceLuid;
        return hasReplacementDebt();
    }

    // Every interface with policy still outstanding. Plural because two legs
    // are the normal steady state during a handover: asking which single one
    // is pending had no answer that was not a lie about one of them.
    [[nodiscard]] virtual std::vector<std::uint64_t> pendingInterfaceLuids()
        const noexcept = 0;

    // Only a readable, generation-matched, canonical userspace endpoint lease
    // or a positively detached payload may be quarantined beside native WG.
    [[nodiscard]] virtual bool isIsolatedUserspaceRetirementLuid(std::uint64_t) const noexcept
    { return false; }

    virtual ~IWindowsWireGuardNetworkPolicy() = default;
};

using WindowsWireGuardAdapterError = VpnAdapterError;
using WindowsWireGuardAdapterResult = VpnAdapterResult;

struct WindowsWireGuardNtAdapterConfiguration {
    std::wstring adapterName{L"Devour Tunnel"};
    std::wstring tunnelType{L"Devour"};
    std::array<std::uint8_t, WireGuardNtGuidBytes> requestedGuid{};
    std::chrono::seconds maximumHandshakeAge{180};
    // Complete set of Devour-owned adapter GUIDs excluded when choosing the physical underlay for a standby endpoint.
    std::vector<std::array<std::uint8_t, WireGuardNtGuidBytes>> excludedAdapterGuids;
    // How many tunnel instances may exist at once. One is the honest default:
    // a build that has not been given room for a second leg must not pretend
    // it can hold a warm standby.
    std::size_t instances{1U};
};

// Name and GUID of one slot, derived from the build-time pin.
//
// Both must differ per slot — WireGuardNT refuses a second adapter sharing
// either — and both must be deterministic, so a restarted agent recognises the
// adapters it left behind without reading anything it may have failed to write.
//
// Slot 0 keeps the configured name and the pinned GUID unchanged: that adapter
// is the installer-owned one. Later slots gain a numeric name suffix, and their
// GUID keeps 120 bits of the pin with the slot mixed into the last byte — a
// node byte, carrying no version or variant meaning.
[[nodiscard]] std::wstring windowsWireGuardInstanceAdapterName(
    std::wstring_view baseName, std::size_t slot);

[[nodiscard]] std::array<std::uint8_t, WireGuardNtGuidBytes>
windowsWireGuardInstanceAdapterGuid(
    const std::array<std::uint8_t, WireGuardNtGuidBytes>& baseGuid,
    std::size_t slot) noexcept;

using WindowsWireGuardAdapterHealth = VpnAdapterHealth;
using WindowsWireGuardInstanceHandle = VpnInstanceHandle;
inline constexpr WindowsWireGuardInstanceHandle
    InvalidWindowsWireGuardInstanceHandle = InvalidVpnInstanceHandle;
using WindowsWireGuardInstanceResult = VpnInstanceResult;
using WindowsWireGuardInstanceDescriptor = VpnInstanceDescriptor;

// Multi-instance WireGuard adapter contract.
//
// The previous contract could not express a handover: `disconnect()` took no
// argument, so "tear down the one being replaced" and "tear down everything"
// were the same call, and `active()`/`activeInterfaceLuid()` answered for an
// instance the caller never named. Here every lifecycle operation names the
// instance it acts on, and the only global operation says so.
using IWindowsWireGuardAdapter = IVpnAdapter;

class WindowsWireGuardNtAdapter final : public IWindowsWireGuardAdapter {
public:
    WindowsWireGuardNtAdapter(
        WindowsWireGuardNtAdapterConfiguration configuration,
        std::shared_ptr<IWindowsWireGuardNtApi> api,
        std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy,
        std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver =
            {});

    WindowsWireGuardNtAdapter(const WindowsWireGuardNtAdapter&) = delete;
    WindowsWireGuardNtAdapter& operator=(const WindowsWireGuardNtAdapter&) =
        delete;

    ~WindowsWireGuardNtAdapter() override;

    [[nodiscard]] std::size_t capacity() const noexcept override;

    [[nodiscard]] WindowsWireGuardInstanceResult create(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;

    [[nodiscard]] bool supportsStandby() const noexcept override;

    [[nodiscard]] WindowsWireGuardInstanceResult createStandby(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;

    [[nodiscard]] bool abandonedCreationSettled() noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterResult promoteStandby(
        WindowsWireGuardInstanceHandle handle) noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterResult suspendActive(
        WindowsWireGuardInstanceHandle handle) noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterResult resumeActive(
        WindowsWireGuardInstanceHandle handle) noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterResult destroy(
        WindowsWireGuardInstanceHandle handle) noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterResult destroyAll() noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterResult recover() noexcept override;

    [[nodiscard]] std::vector<WindowsWireGuardInstanceDescriptor> instances()
        const override;

    [[nodiscard]] std::optional<std::string> candidateId(
        WindowsWireGuardInstanceHandle handle) const noexcept override;

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        WindowsWireGuardInstanceHandle handle) const noexcept override;

    [[nodiscard]] WindowsWireGuardAdapterHealth health(
        WindowsWireGuardInstanceHandle handle) noexcept override;

private:
    enum class SlotRole {
        Active,
        Standby,
        SuspendedActive,
    };

    struct Slot {
        std::wstring name;
        std::array<std::uint8_t, WireGuardNtGuidBytes> guid{};
        WireGuardNtAdapterHandle adapter{nullptr};
        std::optional<std::uint64_t> luid;
        std::optional<std::string> candidateId;
        std::optional<WireGuardConfiguration> configuration;
        // Exact held-instance counters only. Missing telemetry never reuses
        // its cached handshake to manufacture native authentication.
        std::optional<WireGuardNtPeerStatistics> lastPeerStatistics;
        WindowsWireGuardInstanceHandle handle{
            InvalidWindowsWireGuardInstanceHandle};
        SlotRole role{SlotRole::Active};
        bool reserved{false};
        bool cancelRequested{false};
    };

    [[nodiscard]] Slot* findSlotLocked(
        WindowsWireGuardInstanceHandle handle) noexcept;
    [[nodiscard]] const Slot* findSlotLocked(
        WindowsWireGuardInstanceHandle handle) const noexcept;

    [[nodiscard]] WindowsWireGuardInstanceResult createInternal(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext,
        SlotRole role);

    [[nodiscard]] WindowsWireGuardAdapterHealth healthLocked(
        Slot& slot,
        std::chrono::seconds maximumHandshakeAge,
        bool receiveRequired) noexcept;

    [[nodiscard]] WindowsWireGuardAdapterResult failAndCleanupLocked(
        Slot& slot, WindowsWireGuardAdapterError error) noexcept;

    WindowsWireGuardNtAdapterConfiguration configuration_;
    std::shared_ptr<IWindowsWireGuardNtApi> api_;
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy_;
    std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver_;
    mutable std::mutex mutex_;
    std::vector<Slot> slots_;
    WindowsWireGuardInstanceHandle nextHandle_{1U};
};

[[nodiscard]] std::string_view windowsWireGuardAdapterErrorCode(
    WindowsWireGuardAdapterError error) noexcept;

// Stable numeric categories only; never copy an unrecognised wire error string
// into local diagnostics. 65535 denotes an unknown category.
[[nodiscard]] std::uint64_t windowsWireGuardAdapterDiagnosticCode(
    std::string_view errorCode) noexcept;

} // namespace devour::agent

#endif
