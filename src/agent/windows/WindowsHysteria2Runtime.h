#pragma once

#ifdef _WIN32

#include "agent/Hysteria2Adapter.h"
#include "agent/windows/WindowsUserspaceLogLines.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsUserspaceReserveProbe.h"
#include "agent/windows/WindowsDirectLanPolicy.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace devour::agent {

namespace detail {
// The six established admission gates share the unchanged startup deadline.
// Listener inventory is diagnostic only: its correspondence with every
// deployed engine/family configuration has not been established.
[[nodiscard]] bool windowsHysteria2StartupReady(
    const std::function<bool(std::uint64_t)>& observe,
    std::uint64_t& firstUnmetStage) noexcept;
enum WindowsHysteria2ListenerCondition : std::uint64_t {
    ListenerValidSlot = 1U << 0U,
    ListenerChildAliveBefore = 1U << 1U,
    ListenerHeldPidBefore = 1U << 2U,
    ListenerIpv4TableAvailable = 1U << 3U,
    ListenerIpv4PidListen = 1U << 4U,
    ListenerIpv4AddressMatch = 1U << 5U,
    ListenerIpv6Required = 1U << 6U,
    ListenerIpv6TableAvailable = 1U << 7U,
    ListenerIpv6PidListen = 1U << 8U,
    ListenerIpv6AddressMatch = 1U << 9U,
    ListenerChildAliveAfter = 1U << 10U,
    ListenerHeldPidAfter = 1U << 11U,
};
struct WindowsHysteria2ListenerWitness {
    std::uint32_t childProcessId{};
    std::uint32_t heldProcessIdBefore{};
    std::uint32_t heldProcessIdAfter{};
    bool childAliveBefore{};
    bool childAliveAfter{};
    bool ipv4TableAvailable{};
    bool ipv6TableAvailable{};
    // This is the old adapter-family inference, not an engine declaration.
    bool ipv6Required{};
};
struct WindowsHysteria2ListenerEndpoint {
    std::uint32_t family{};
    // Raw listener-table state, including unexpected values. Diagnostic
    // retention is independent of the unchanged exact LISTEN predicate.
    std::uint32_t nativeState{};
    std::array<std::uint8_t, 16U> address{};
    std::uint16_t port{};
    std::uint32_t scopeId{};
};
struct WindowsHysteria2ListenerObservation {
    static constexpr std::size_t MaximumEndpoints = 32U;
    std::uint64_t conditions{};
    std::uint32_t ipv4OwnedListenRows{};
    std::uint32_t ipv6OwnedListenRows{};
    std::uint32_t ipv4OwnedPidRows{};
    std::uint32_t ipv6OwnedPidRows{};
    std::array<WindowsHysteria2ListenerEndpoint, MaximumEndpoints> endpoints{};
    std::size_t endpointCount{};
    std::size_t droppedEndpoints{};
    [[nodiscard]] bool previousPredicateMatched() const noexcept;
};
enum class WindowsHysteria2ListenerSubmission : std::uint8_t { Queued, Busy, Failed };
// The injected submitter only transfers work to an asynchronous executor.
// False/throw means no work was accepted; completion releases the shared cap.
// This boundary lets inert tests prove submission/cap/failure behavior without
// starting a thread, opening a process or reading the real TCP tables.
[[nodiscard]] WindowsHysteria2ListenerSubmission windowsHysteria2SubmitListenerObservation(
    std::atomic<bool>& inFlight, const std::function<bool()>& submit) noexcept;
// Inert projection of OWNER_PID_LISTENER rows, shared with native diagnostics.
// Retain the old exact-match predicate only as an observation and regression
// control. It has no authority to admit or reject a connection.
[[nodiscard]] WindowsHysteria2ListenerObservation windowsHysteria2ObserveTunTcpForwarders(
    const WindowsHysteria2ListenerWitness& witness, const WindowsUserspaceSlotIdentity& slot,
    std::span<const MIB_TCPROW_OWNER_PID> ipv4,
    std::span<const MIB_TCP6ROW_OWNER_PID> ipv6) noexcept;
// Numeric-only writer shared with inert sink-level tests. It performs no
// process, table, adapter, socket, service or WFP observations/mutations.
void windowsHysteria2RecordListenerObservation(const WindowsHysteria2ListenerWitness& witness,
    const WindowsUserspaceSlotIdentity& slot, std::uint64_t token, std::uint64_t ordinal,
    const WindowsHysteria2ListenerObservation& observation) noexcept;
[[nodiscard]] bool windowsHysteria2OwnsTunTcpForwarders(
    std::uint32_t childProcessId, const WindowsUserspaceSlotIdentity& slot,
    std::span<const MIB_TCPROW_OWNER_PID> ipv4,
    std::span<const MIB_TCP6ROW_OWNER_PID> ipv6,
    bool ipv6Required) noexcept;
// Applied while the owned child is suspended, before it can enter Wintun/PnP.
// Retains the one-child limit while clearing KILL_ON_JOB_CLOSE.
[[nodiscard]] bool allowWindowsHysteria2ManagedChildToFinish(void* job) noexcept;
// Consumes the private parent write handle, requests one graceful stop and
// waits only for the held child handle. False means natural shutdown is still
// pending; a resumed engine must remain alive to complete native PnP close.
[[nodiscard]] bool stopWindowsHysteria2ProcessGracefully(
    void* process, void* stopInput,
    std::chrono::milliseconds timeout = std::chrono::milliseconds(1500)) noexcept;
}

inline constexpr std::uint64_t WindowsHysteria2BootstrapLuid =
    (std::numeric_limits<std::uint64_t>::max)();

struct WindowsHysteria2RuntimeConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::wstring interfaceAlias{L"DevourHy2"};
    std::chrono::milliseconds startupTimeout{8000};
    std::optional<std::chrono::steady_clock::time_point> adapterReadyDeadline;
    std::function<std::chrono::steady_clock::time_point()> monotonicNow;
    // Pure snapshot injection for tests; production reads the selected lease
    // underlay's current assigned prefixes and directly-on-link routes.
    std::function<std::optional<WindowsDirectLanPolicy>(std::uint64_t)> directLanPolicyReader;
    std::function<std::optional<WindowsDirectLanPolicy>(const WireGuardEndpoint&)> directLanEndpointPolicyReader;
    WindowsUserspaceSlot slot{WindowsUserspaceSlot::Primary};
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy;
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids;
    // Recovery remains available when the engine is disabled/uninstalled.
    // This mode cannot start a process or advertise an executable capacity.
    bool recoveryOnly{false};
    // Optional compatibility-housekeeping boundary; failure is retried, but
    // cannot veto core owned teardown. Empty uses the native legacy scanner.
    std::function<bool()> legacyFirewallCleanup;
};

[[nodiscard]] bool isValidWindowsHysteria2RuntimeConfiguration(
    const WindowsHysteria2RuntimeConfiguration& configuration) noexcept;

// sing-tun asks Wintun for a stable adapter GUID by interpreting the raw MD5
// bytes of "wintun" + interface name as a native Windows GUID. Keeping that
// derivation here lets NLM exclude the exact Hysteria interface before it is
// created, instead of accidentally treating our own tunnel as an uplink.
[[nodiscard]] std::optional<std::array<std::uint8_t, 16>>
windowsHysteria2AdapterGuid(std::string_view interfaceName) noexcept;

struct WindowsHysteria2ProcessStart {
    std::uint64_t token{0U};
    std::uint64_t interfaceLuid{0U};
    std::shared_ptr<const IWindowsUserspaceProcessWitness> processWitness;

    [[nodiscard]] bool started() const noexcept
    {
        return token != 0U && interfaceLuid != 0U;
    }
};

struct WindowsHysteria2ProcessHealth {
    bool alive{false};
    // The QUIC connection to the server is up now: "connected to server" was
    // logged and no fixed native closure event since (the engine's handshake, as a
    // WireGuard handshake is for WireGuard), not merely "it connected once".
    bool authenticated{false};
    // TUN interface octets: traffic figures. They cannot gate anything (the
    // TUN stack writes local packets back into the interface); the data gate
    // is the connection itself - a process is started only once it logged
    // "connected to server".
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    std::optional<std::uint32_t> unexpectedExitCode;
};

// What one line of the engine's JSON log says about its connection to the
// server. The client reconnects on its own and keeps the process and TUN up
// meanwhile, so the process being alive says nothing about the connection.
enum class WindowsHysteria2LogEvent : std::uint8_t {
    None,
    // "connected to server" (first connection or a successful reconnect).
    Connected,
    // The authenticated native QUIC context closed, independently of flows.
    ConnectionLost,
};

// Only fixed top-level native event messages are authoritative. Target errors,
// stream errors and public diagnostic requests never decide entry liveness.
[[nodiscard]] WindowsHysteria2LogEvent classifyWindowsHysteria2LogLine(
    std::string_view line) noexcept;

// Fixed private-pipe observations only, never native-entry authority. The
// pinned engine logs a TUN TCP request after local accept, immediately before
// HyClient.TCP; it does not log successful QUIC stream-open or byte counts.
enum class WindowsHysteria2DataPathEvent : std::uint8_t {
    None, TunStarting, ProxyListening, TunTcpAccepted, TunTcpClosed, TunTcpError,
    TunUdpRequest, TunUdpError, ProxyTcpRequest, ProxyTcpClosed, ProxyTcpError,
    QuicConnected, QuicClosed,
};
enum class WindowsHysteria2DataPathError : std::uint8_t {
    None, Timeout, Refused, Unreachable, QuicTransport, Closed, Unknown,
};
struct WindowsHysteria2DataPathObservation {
    WindowsHysteria2DataPathEvent event{};
    WindowsHysteria2DataPathError error{};
};
[[nodiscard]] WindowsHysteria2DataPathObservation classifyWindowsHysteria2DataPathLogLine(
    std::string_view line) noexcept;
// The engine's private JSON log is consumed, reduced to fixed counters and
// discarded. It is never copied to the public diagnostic sink or a file.
inline constexpr std::string_view WindowsHysteria2PrivateLogLevel = "debug";

// Only these fixed categories cross the diagnostic boundary. The engine's
// error text may contain an endpoint, user name or credential and is never
// copied to our diagnostic log.
enum class WindowsHysteria2FatalCategory : std::uint8_t {
    None, ConfigurationRead, ConfigurationParse, ConfigurationLoad,
    ClientInitialization, TunInitialization, LocalProxy, MissingMode,
};
[[nodiscard]] WindowsHysteria2FatalCategory classifyWindowsHysteria2FatalLogLine(
    std::string_view line) noexcept;

// Fixed, append-only subtype for ClientInitialization. Never exposes the
// engine's error text, even when it contains a server address or credential.
enum class WindowsHysteria2InitializationFailure : std::uint8_t {
    None, CertificateTrust, CertificateName, CertificatePin, Authentication401,
    Authentication403, Timeout, SocketRefused, SocketUnreachable, Configuration,
    Unknown, QuicTransport,
};
[[nodiscard]] WindowsHysteria2InitializationFailure
classifyWindowsHysteria2InitializationFailure(std::string_view line) noexcept;
[[nodiscard]] VpnAdapterError windowsHysteria2InitializationAdapterError(
    WindowsHysteria2InitializationFailure failure) noexcept;

using WindowsHysteria2LogLines = WindowsUserspaceLogLines;

class IWindowsHysteria2ProcessApi {
public:
    // A false stop result may be retried by the runtime while the concrete
    // API retains the exact child/slot on its native retirement worker.
    [[nodiscard]] virtual bool asynchronousRetirement() const noexcept { return false; }
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    [[nodiscard]] virtual VpnAdapterError preflightAdapterCreation() noexcept
    { return VpnAdapterError::None; }
    [[nodiscard]] virtual VpnAdapterError lastStartError() const noexcept
    { return VpnAdapterError::EngineStartFailure; }
    [[nodiscard]] virtual std::optional<std::uint32_t> lastUnexpectedExitCode() const noexcept
    { return std::nullopt; }
    [[nodiscard]] virtual std::optional<WindowsHysteria2ProcessStart> start(
        const WindowsHysteria2RuntimeConfiguration& configuration,
        profile::SecretBytes yamlConfiguration) = 0;
    [[nodiscard]] virtual bool stop(std::uint64_t token) noexcept = 0;
    [[nodiscard]] virtual bool stopAll() noexcept = 0;
    // Success transfers final cleanup to the owned worker. The callback must
    // retain its dependencies and may run only after the exact child exits.
    [[nodiscard]] virtual bool stopAndCleanup(std::uint64_t token, std::function<bool()> cleanup) noexcept
    { return (token != 0U ? stop(token) : stopAll()) && cleanup(); }
    [[nodiscard]] virtual bool waitForStopCleanup(std::chrono::steady_clock::time_point) noexcept
    { return true; }
    [[nodiscard]] virtual bool stopCleanupPending() const noexcept { return false; }
    [[nodiscard]] virtual VpnAdapterError stopCleanupError() const noexcept
    { return VpnAdapterError::CleanupFailure; }
    [[nodiscard]] virtual WindowsHysteria2ProcessHealth health(
        std::uint64_t token,
        std::uint64_t interfaceLuid) noexcept = 0;

    virtual ~IWindowsHysteria2ProcessApi() = default;
};

class WindowsSystemHysteria2ProcessApi final
    : public IWindowsHysteria2ProcessApi {
public:
    WindowsSystemHysteria2ProcessApi();
    ~WindowsSystemHysteria2ProcessApi() override;
    [[nodiscard]] bool asynchronousRetirement() const noexcept override { return true; }

    void resetConnectCancellation() noexcept override;
    void requestConnectCancellation() noexcept override;
    [[nodiscard]] VpnAdapterError preflightAdapterCreation() noexcept override;
    [[nodiscard]] VpnAdapterError lastStartError() const noexcept override;

    [[nodiscard]] std::optional<WindowsHysteria2ProcessStart> start(
        const WindowsHysteria2RuntimeConfiguration& configuration,
        profile::SecretBytes yamlConfiguration) override;
    [[nodiscard]] bool stop(std::uint64_t token) noexcept override;
    [[nodiscard]] bool stopAll() noexcept override;
    [[nodiscard]] bool stopAndCleanup(std::uint64_t token, std::function<bool()> cleanup) noexcept override;
    [[nodiscard]] bool waitForStopCleanup(std::chrono::steady_clock::time_point deadline) noexcept override;
    [[nodiscard]] bool stopCleanupPending() const noexcept override;
    [[nodiscard]] VpnAdapterError stopCleanupError() const noexcept override;
    [[nodiscard]] std::optional<std::uint32_t> lastUnexpectedExitCode() const noexcept override;
    [[nodiscard]] WindowsHysteria2ProcessHealth health(
        std::uint64_t token,
        std::uint64_t interfaceLuid) noexcept override;

private:
    struct State;
    std::unique_ptr<State> state_;
};

class WindowsHysteria2Runtime final : public IHysteria2Runtime {
public:
    WindowsHysteria2Runtime(
        WindowsHysteria2RuntimeConfiguration configuration,
        std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
        std::shared_ptr<IWindowsHysteria2ProcessApi> processApi = {},
        std::shared_ptr<IWindowsUserspaceReserveProbe> reserveProbe = {});
    ~WindowsHysteria2Runtime() override;

    void resetConnectCancellation() noexcept override { processApi_->resetConnectCancellation(); }
    void requestConnectCancellation() noexcept override { processApi_->requestConnectCancellation(); }

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool cleanupDebt() const noexcept;
    [[nodiscard]] bool ownedRetirementPending() const noexcept;
    // Exact slot ownership, including terminal quarantine; never reuse by this
    // observation alone. The caller must separately prove payload detachment.
    [[nodiscard]] std::optional<std::uint64_t> ownedRetirementLeaseKey() const noexcept;
    [[nodiscard]] bool retirementPayloadDetached() const noexcept;
    [[nodiscard]] bool retirementQuarantined() const noexcept;
    [[nodiscard]] const WindowsHysteria2RuntimeConfiguration& configuration() const noexcept
    { return configuration_; }
    [[nodiscard]] bool independentSlotFrom(const WindowsHysteria2Runtime& other) const noexcept;
    [[nodiscard]] bool agentManagedProtectionAvailable() const noexcept override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnInstanceResult startConfigured(
        std::string_view candidateId, Hysteria2Configuration configuration) override;
    [[nodiscard]] VpnInstanceResult startConfiguredStandby(
        std::string_view candidateId, Hysteria2Configuration configuration) override;
    [[nodiscard]] VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        const WireGuardEndpoint& endpoint,
        std::uint16_t mtu,
        profile::SecretBytes yamlConfiguration) override;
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
    [[nodiscard]] VpnAdapterResult stopLocked() noexcept;
    [[nodiscard]] VpnInstanceResult startManaged(
        std::string_view candidateId, Hysteria2Configuration configuration,
        bool standby);
    [[nodiscard]] VpnAdapterResult stopManagedLocked() noexcept;
    [[nodiscard]] VpnAdapterHealth healthLocked() noexcept;
    [[nodiscard]] bool managedNetworkHealthy() const noexcept;
    [[nodiscard]] bool nativeEntryHealthy() noexcept;
    void queueRetirementLocked();

    WindowsHysteria2RuntimeConfiguration configuration_;
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard_;
    std::shared_ptr<IWindowsHysteria2ProcessApi> processApi_;
    std::shared_ptr<IWindowsUserspaceReserveProbe> reserveProbe_;
    mutable std::mutex mutex_;
    std::optional<VpnInstanceDescriptor> active_;
    std::uint64_t processToken_{0U};
    WireGuardEndpoint endpoint_;
    VpnInstanceHandle nextHandle_{1U};
    enum class Role { Active, Standby, SuspendedActive };
    Role role_{Role::Active};
    bool endpointLeaseHeld_{false};
    bool processStopped_{false};
    bool suspensionPending_{false};
    std::optional<WireGuardConfiguration> payload_;
    std::optional<WindowsDirectLanPolicy> directLanPolicy_;
    bool directLanRequested_{false};
    std::shared_ptr<const WindowsUserspaceProxyAccess> proxy_;
    std::shared_ptr<const IWindowsUserspaceProcessWitness> processWitness_;
    std::optional<WindowsUserspaceReserveProbeRequest> probeRequest_;
    std::uint64_t slotEpoch_{0U};
    std::uint64_t lastProbeSequence_{0U};
    std::size_t consecutiveProbeFailures_{0U};
    bool quicAuthenticated_{false};
    std::optional<std::chrono::steady_clock::time_point> quicReconnectDeadline_;
    bool retirementPending_{false};
    bool retirementDebt_{false};
    // Destroyed first: no worker may outlive the runtime/network owner.
    std::jthread retirementWorker_;
};

} // namespace devour::agent

#endif
