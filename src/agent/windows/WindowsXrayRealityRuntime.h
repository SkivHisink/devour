#pragma once

#ifdef _WIN32

#include "agent/XrayRealityAdapter.h"
#include "agent/SplitTunnelPolicyStore.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsWireGuardEndpointResolver.h"
#include "agent/windows/WindowsUserspaceReserveProbe.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

namespace devour::agent {

using WindowsXrayEntry = std::variant<XrayRealityConfiguration, WireGuardConfiguration,
    Hysteria2Configuration, AmneziaWireGuardConfiguration>;

namespace detail {
[[nodiscard]] bool allowWindowsXrayManagedChildToFinish(void* nativeJob) noexcept;
}

inline constexpr std::uint64_t WindowsXrayBootstrapLuid =
    (std::numeric_limits<std::uint64_t>::max)() - 1U;

struct WindowsXrayRealityRuntimeConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::filesystem::path wintunPath;
    std::string expectedWintunSha256;
    std::wstring interfaceAlias{L"DevourXray"};
    WindowsUserspaceSlot slot{WindowsUserspaceSlot::Primary};
    bool recoveryOnly{false};
    std::chrono::milliseconds startupTimeout{8000};
    std::optional<std::chrono::steady_clock::time_point> adapterReadyDeadline;
    std::function<std::chrono::steady_clock::time_point()> monotonicNow;
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids;
    std::shared_ptr<SplitTunnelPolicyStore> splitTunnel;
    // Fixed privileged service-owned file; never accepted from app/profile IPC.
    std::filesystem::path routingSnapshotPath;
};

[[nodiscard]] bool isValidWindowsXrayRealityRuntimeConfiguration(
    const WindowsXrayRealityRuntimeConfiguration& configuration) noexcept;

// Xray v26.3.27 passes the raw MD5 bytes of the configured TUN name to
// WintunCreateAdapter as a native Windows GUID.
[[nodiscard]] std::optional<std::array<std::uint8_t, 16U>>
windowsXrayRealityAdapterGuid(std::string_view interfaceName) noexcept;

enum class WindowsXrayFatalCategory : std::uint8_t {
    None, ConfigurationLoad, ServerCreation, TunInitialization, LocalListener,
    Startup,
};
// A bounded fixed category only; no engine output is persisted.
[[nodiscard]] WindowsXrayFatalCategory classifyWindowsXrayFatalLogLine(
    std::string_view line) noexcept;

// Only fixed redacted line categories are retained. Endpoint, user ID, URI,
// certificate and target text never enter this bounded diagnostic ring.
// Append-only operation 121 ordinals: these are categories, not error codes.
enum class WindowsXrayConnectLogEntry : std::uint8_t {
    Other, Started, Accepted, Dial, RealityHandshake, HandshakeTimeout,
    Certificate, Authentication, Refused, NetworkUnreachable, Eof, Fatal,
    EntryTransportAlive, EntryTransportDead, EntryTransportUnknown,
};
[[nodiscard]] WindowsXrayConnectLogEntry classifyWindowsXrayConnectLogLine(std::string_view line) noexcept;
// Exact owned-engine records only; general stderr text is never entry evidence.
[[nodiscard]] std::optional<EntryLiveness> classifyWindowsXrayEntryLogLine(
    std::string_view line) noexcept;
class WindowsXrayEntryObservation {
public:
    void observe(std::string_view line) noexcept;
    [[nodiscard]] EntryLiveness liveness() const noexcept { return liveness_; }
    [[nodiscard]] bool authenticated() const noexcept { return authenticated_; }
private:
    EntryLiveness liveness_{EntryLiveness::Unknown};
    bool authenticated_{false};
};
class WindowsXrayConnectLogRing {
public:
    static constexpr std::size_t Capacity = 32U;
    // Unclassified chatter must not evict transport/failure evidence. Exact
    // owned-entry records retain their own categories without granting proof.
    void observe(std::string_view line) noexcept;
    [[nodiscard]] std::vector<WindowsXrayConnectLogEntry> snapshot() const;
private:
    std::array<WindowsXrayConnectLogEntry, Capacity> entries_{};
    std::size_t next_{0U};
    std::size_t size_{0U};
};
[[nodiscard]] VpnAdapterError windowsXrayProbeFailureCode(std::uint8_t stage) noexcept;

struct WindowsXrayUnderlay {
    std::uint64_t interfaceLuid{0U};
    std::string interfaceAlias;
};

class IWindowsXrayUnderlayApi {
public:
    [[nodiscard]] virtual std::optional<WindowsXrayUnderlay> resolve(
        const WireGuardIpAddress& endpoint,
        std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids)
        noexcept = 0;
    [[nodiscard]] virtual std::vector<WireGuardIpPrefix> lanPrefixes(std::uint64_t,
        std::span<const std::array<std::uint8_t, 16U>>) noexcept { return {}; }
    virtual ~IWindowsXrayUnderlayApi() = default;
};

class WindowsSystemXrayUnderlayApi final : public IWindowsXrayUnderlayApi {
public:
    [[nodiscard]] std::optional<WindowsXrayUnderlay> resolve(
        const WireGuardIpAddress& endpoint,
        std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids)
        noexcept override;
    [[nodiscard]] std::vector<WireGuardIpPrefix> lanPrefixes(std::uint64_t,
        std::span<const std::array<std::uint8_t, 16U>>) noexcept override;
};

struct WindowsXrayProcessStart {
    std::uint64_t token{0U};
    std::uint64_t interfaceLuid{0U};
    std::shared_ptr<const IWindowsUserspaceProcessWitness> witness;

    [[nodiscard]] bool started() const noexcept
    {
        return token != 0U && interfaceLuid != 0U;
    }
};

struct WindowsXrayProcessHealth {
    bool alive{false};
    bool ready{false};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    std::optional<std::uint32_t> unexpectedExitCode;
    EntryLiveness entryLiveness{EntryLiveness::Unknown};
    // Historical authenticated REALITY establishment for this exact child. Idle
    // Unknown retains this fact; only a native Alive record can establish it.
    bool nativeEntryAuthenticated{false};
};

enum class WindowsXrayRoutingUpdate : std::uint8_t { Applied, Rejected, Uncertain };
enum class WindowsXrayApplicationPolicyOperation : std::uint8_t { Probe, Prepare, Publish, Hold, Rollback };

class IWindowsXrayProcessApi {
public:
    [[nodiscard]] virtual bool supportsLiveRoutingRules() const noexcept { return false; }
    [[nodiscard]] virtual WindowsXrayRoutingUpdate replaceRoutingRules(std::uint64_t,
        std::span<const std::uint8_t>) noexcept { return WindowsXrayRoutingUpdate::Rejected; }
    [[nodiscard]] virtual WindowsXrayRoutingUpdate applicationPolicyControl(std::uint64_t,
        WindowsXrayApplicationPolicyOperation, std::uint64_t,
        std::span<const std::uint8_t> = {}) noexcept { return WindowsXrayRoutingUpdate::Rejected; }
    [[nodiscard]] virtual bool asynchronousRetirement() const noexcept { return false; }
    virtual void attachConnectDiagnostics() noexcept {}
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    [[nodiscard]] virtual VpnAdapterError preflightAdapterCreation() noexcept
    { return VpnAdapterError::None; }
    [[nodiscard]] virtual VpnAdapterError lastStartError() const noexcept
    { return VpnAdapterError::EngineStartFailure; }
    [[nodiscard]] virtual std::optional<std::uint32_t> lastUnexpectedExitCode() const noexcept
    { return std::nullopt; }
    [[nodiscard]] virtual std::optional<WindowsXrayProcessStart> start(
        const WindowsXrayRealityRuntimeConfiguration& configuration,
        profile::SecretBytes jsonConfiguration) = 0;
    [[nodiscard]] virtual bool stop(std::uint64_t token) noexcept = 0;
    [[nodiscard]] virtual bool stopAll() noexcept = 0;
    [[nodiscard]] virtual bool stopAndCleanup(std::uint64_t token, std::function<bool()> cleanup) noexcept
    { return (token != 0U ? stop(token) : stopAll()) && cleanup(); }
    [[nodiscard]] virtual bool waitForStopCleanup(std::chrono::steady_clock::time_point) noexcept
    { return true; }
    [[nodiscard]] virtual bool stopCleanupPending() const noexcept { return false; }
    [[nodiscard]] virtual VpnAdapterError stopCleanupError() const noexcept
    { return VpnAdapterError::CleanupFailure; }
    [[nodiscard]] virtual WindowsXrayProcessHealth health(
        std::uint64_t token, std::uint64_t interfaceLuid) noexcept = 0;
    virtual ~IWindowsXrayProcessApi() = default;
};

class WindowsSystemXrayProcessApi final : public IWindowsXrayProcessApi {
public:
    WindowsSystemXrayProcessApi();
    ~WindowsSystemXrayProcessApi() override;
    [[nodiscard]] bool supportsLiveRoutingRules() const noexcept override { return true; }
    [[nodiscard]] WindowsXrayRoutingUpdate replaceRoutingRules(std::uint64_t token,
        std::span<const std::uint8_t> json) noexcept override;
    [[nodiscard]] WindowsXrayRoutingUpdate applicationPolicyControl(std::uint64_t token,
        WindowsXrayApplicationPolicyOperation, std::uint64_t revision,
        std::span<const std::uint8_t> routing) noexcept override;
    [[nodiscard]] bool asynchronousRetirement() const noexcept override { return true; }

    void resetConnectCancellation() noexcept override;
    void requestConnectCancellation() noexcept override;
    [[nodiscard]] VpnAdapterError preflightAdapterCreation() noexcept override;
    [[nodiscard]] VpnAdapterError lastStartError() const noexcept override;
    void attachConnectDiagnostics() noexcept override;

    [[nodiscard]] std::optional<WindowsXrayProcessStart> start(
        const WindowsXrayRealityRuntimeConfiguration& configuration,
        profile::SecretBytes jsonConfiguration) override;
    [[nodiscard]] bool stop(std::uint64_t token) noexcept override;
    [[nodiscard]] bool stopAll() noexcept override;
    [[nodiscard]] bool stopAndCleanup(std::uint64_t token, std::function<bool()> cleanup) noexcept override;
    [[nodiscard]] bool waitForStopCleanup(std::chrono::steady_clock::time_point deadline) noexcept override;
    [[nodiscard]] bool stopCleanupPending() const noexcept override;
    [[nodiscard]] VpnAdapterError stopCleanupError() const noexcept override;
    [[nodiscard]] std::optional<std::uint32_t> lastUnexpectedExitCode() const noexcept override;
    [[nodiscard]] WindowsXrayProcessHealth health(
        std::uint64_t token, std::uint64_t interfaceLuid) noexcept override;

private:
    struct State;
    std::unique_ptr<State> state_;
};

class WindowsXrayRealityRuntime final : public IXrayRealityRuntime {
public:
    WindowsXrayRealityRuntime(
        WindowsXrayRealityRuntimeConfiguration configuration,
        std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
        std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy,
        std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver,
        std::shared_ptr<IWindowsXrayUnderlayApi> underlayApi = {},
        std::shared_ptr<IWindowsXrayProcessApi> processApi = {},
        std::shared_ptr<IWindowsUserspaceReserveProbe> reserveProbe = {},
        std::shared_ptr<IWindowsXrayEndpointPermit> endpointPermit = {});
    ~WindowsXrayRealityRuntime() override;

    void resetConnectCancellation() noexcept override { processApi_->resetConnectCancellation(); }
    void requestConnectCancellation() noexcept override { processApi_->requestConnectCancellation(); }

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool ownedRetirementPending() const noexcept;
    // Exact slot ownership, including terminal quarantine; never reuse by this
    // observation alone. The caller must separately prove payload detachment.
    [[nodiscard]] std::optional<std::uint64_t> ownedRetirementLeaseKey() const noexcept;
    [[nodiscard]] bool retirementPayloadDetached() const noexcept;
    [[nodiscard]] bool retirementQuarantined() const noexcept;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        XrayRealityConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startWireGuard(
        std::string_view candidateId, WireGuardConfiguration configuration) override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnInstanceResult startStandby(
        std::string_view candidateId, XrayRealityConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startWireGuardStandby(
        std::string_view candidateId, WireGuardConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startHysteria2(
        std::string_view candidateId, Hysteria2Configuration configuration, bool standby) override;
    [[nodiscard]] VpnInstanceResult startAmneziaWireGuard(
        std::string_view candidateId, AmneziaWireGuardConfiguration configuration, bool standby) override;
    [[nodiscard]] VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] const WindowsUserspaceSlotIdentity& slotIdentity() const noexcept;
    [[nodiscard]] bool sharesProtectionWith(const WindowsXrayRealityRuntime& other) const noexcept;
    [[nodiscard]] bool cleanupDebt() const noexcept;
    [[nodiscard]] VpnAdapterResult stop(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override;

private:
    friend class WindowsXrayRealityRuntimePool;
    enum class Role : std::uint8_t { Starting, Standby, Active, Suspended, FailedPromotion };
    [[nodiscard]] VpnInstanceResult startInternal(
        std::string_view candidateId, WindowsXrayEntry configuration, bool standby,
        std::optional<WireGuardIpAddress> excludedEndpoint = std::nullopt);
    [[nodiscard]] std::optional<WireGuardIpAddress> endpointAddress() const;
    [[nodiscard]] VpnAdapterResult applyRoutingRules(const SplitTunnelPolicy& policy) noexcept;
    [[nodiscard]] SplitTunnelPolicy appliedRoutingRules() const;
    [[nodiscard]] bool liveApplicationPolicyAvailable() noexcept;
    [[nodiscard]] WindowsXrayRoutingUpdate prepareApplicationPolicy(const SplitTunnelPolicy&) noexcept;
    [[nodiscard]] bool publishApplicationPolicy() noexcept;
    [[nodiscard]] bool holdApplicationPolicy() noexcept;
    [[nodiscard]] bool rollbackApplicationPolicy() noexcept;
    void acceptApplicationPolicy() noexcept;
    [[nodiscard]] std::vector<std::string> lanRoutingPrefixesLocked() const;
    struct LanRoutingProjection {
        std::vector<WireGuardIpPrefix> routes;
        std::vector<WindowsRoutingRuleBlock> blocks;
        bool applicationBypass{false};
    };
    [[nodiscard]] std::optional<LanRoutingProjection> projectLanRoutingLocked(const SplitTunnelPolicy&) const;
    [[nodiscard]] bool updateDirectPermitLocked(SplitTunnelMode mode) noexcept;
    [[nodiscard]] bool setUdpCaptureDirectModeLocked(SplitTunnelMode mode);
    [[nodiscard]] VpnInstanceResult failStartLocked(VpnAdapterError error) noexcept;
    [[nodiscard]] VpnAdapterHealth healthLocked();
    [[nodiscard]] bool standbyReadyLocked();
    [[nodiscard]] VpnAdapterResult stopLocked() noexcept;
    void queueRetirementLocked();

    WindowsXrayRealityRuntimeConfiguration configuration_;
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard_;
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy_;
    std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver_;
    std::shared_ptr<IWindowsXrayUnderlayApi> underlayApi_;
    std::shared_ptr<IWindowsXrayProcessApi> processApi_;
    std::shared_ptr<IWindowsUserspaceReserveProbe> reserveProbe_;
    std::shared_ptr<IWindowsXrayEndpointPermit> endpointPermit_;
    mutable std::mutex mutex_;
    std::optional<VpnInstanceDescriptor> active_;
    std::uint64_t processToken_{0U};
    VpnInstanceHandle nextHandle_{1U};
    Role role_{Role::Starting};
    // Ordinary TLS authenticates no proxy credentials. Only REALITY may use
    // native handshake evidence; other entries require the owned proxy proof.
    bool nativeRealityAuthenticationAllowed_{false};
    bool endpointLeaseHeld_{false};
    bool endpointPermitHeld_{false};
    bool payloadLegHeld_{false};
    bool udpCaptureEntry_{false};
    bool allowLan_{false};
    bool routingStateUncertain_{false};
    std::uint64_t underlayLuid_{0U};
    SplitTunnelMode activeDirectMode_{SplitTunnelMode::Off};
    SplitTunnelPolicy appliedRoutingPolicy_;
    std::vector<std::uint8_t> appliedRoutingJson_;
    struct PendingApplicationPolicy {
        std::uint64_t revision;
        SplitTunnelPolicy policy;
        std::vector<std::uint8_t> json;
    };
    std::uint64_t applicationPolicyRevision_{0U};
    std::optional<PendingApplicationPolicy> pendingApplicationPolicy_;
    LanRoutingProjection appliedLanRouting_;
    std::optional<WireGuardConfiguration> networkConfiguration_;
    std::shared_ptr<const WindowsUserspaceProxyAccess> proxy_;
    std::shared_ptr<const IWindowsUserspaceProcessWitness> processWitness_;
    std::optional<WindowsUserspaceReserveProbeRequest> probeRequest_;
    // Successful forced-private-proxy traffic proves this exact child's entry.
    // Failed/missing diagnostics retain the fact, never fresh Alive telemetry.
    std::optional<WindowsUserspaceProcessIdentity> proofEntryProcess_;
    std::uint64_t lastProbeSequence_{0U};
    std::size_t consecutiveProbeFailures_{0U};
    std::uint64_t epoch_{0U};
    bool retirementPending_{false};
    bool retirementDebt_{false};
    std::jthread retirementWorker_;
};

} // namespace devour::agent

#endif
