#pragma once

#ifdef _WIN32

#include "agent/AgentEncryptionIdentity.h"
#include "agent/ProfileValidityLease.h"
#include "agent/StageProfileJournal.h"
#include "agent/windows/WindowsTunnelHealthProbe.h"
#include "agent/windows/WindowsConnectionDiagnosticSession.h"
#include "agent/windows/WindowsWireGuardConnectWatchdog.h"
#include "agent/windows/WindowsWireGuardNtAdapter.h"
#include "agent/windows/WindowsForeignVpnRouteCheck.h"
#include "failover/NetworkScope.h"
#include "failover/PostOnlinePeerRxStall.h"
#include "diagnostics/DiagnosticSpan.h"

#include <cstdint>
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

class IWindowsWireGuardSessionJournal;
class IWindowsWireGuardStandbyJournal;
class SplitTunnelPolicyStore;
struct WindowsTrafficJournalBindingObservation;
struct WindowsWireGuardStandbyAsyncState;

using WindowsWireGuardSessionSelection =
    LocalAgentSessionSelection;

[[nodiscard]] bool isValidWindowsWireGuardSessionSelection(
    const WindowsWireGuardSessionSelection& selection)
    noexcept;

using WindowsWireGuardSessionError =
    LocalAgentSessionError;

struct WindowsWireGuardSessionResult {
    WindowsWireGuardSessionError error{
        WindowsWireGuardSessionError::None};
    WindowsWireGuardAdapterError adapterError{
        WindowsWireGuardAdapterError::None};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == WindowsWireGuardSessionError::None;
    }
};

struct WindowsWireGuardSessionStatus {
    WindowsWireGuardSessionResult result;
    LocalAgentConnectionState state{
        LocalAgentConnectionState::Disconnected};
    std::optional<WindowsWireGuardSessionSelection>
        selection;
    // Native-only receipt metadata from this exact durable snapshot. A
    // transport may acknowledge a recovered, disconnected result without
    // requiring a restarted client to know the previous operation key.
    // Never populated for a live Applied operation or serialized on the wire.
    std::optional<std::string> recoveredOperationIdempotencyKey;
};

struct WindowsTunnelRouteAddresses {
    std::uint64_t interfaceLuid{0U};
    std::vector<std::string> sourceAddresses;
    std::vector<std::string> dnsServers;
    std::uint32_t interfaceIndex{0U};
    std::vector<std::string> tunnelPrefixes;
};

// Fresh interface-scoped OS readback. Injection is for deterministic tests;
// production defaults to bounded GetAdaptersAddresses for the exact LUID.
using WindowsTunnelRouteReader = std::function<
    std::optional<WindowsTunnelRouteAddresses>(std::uint64_t)>;
// nullopt leaves the ordinary exact-interface DNS requirement in effect;
// an empty vector explicitly refuses an unavailable inverse binding.
using WindowsInverseTunnelDnsReader = std::function<
    std::optional<std::vector<std::string>>(std::uint64_t)>;
using WindowsInverseTunnelRouteReader = std::function<
    std::optional<std::vector<WireGuardIpPrefix>>()>;
using WindowsWireGuardStandbyExecutor =
    std::function<void(std::function<void()>)>;

// Production uses native endpoint-only reserves. The fixture policy also
// exercises the separate diagnostic and userspace reserve implementations.
enum class WindowsWarmStandbyPolicy : std::uint8_t {
    ColdFailover,
    Production,
    IsolatedTestsOnly,
};

enum class WindowsWarmStandbyHandover : std::uint8_t {
    Unavailable,
    NoBlocking,
    Guarded,
};

// Native-only, short-lived transport evidence for a nested LAN connection.
// The generation changes even if an adapter reuses the same handle and LUID.
// Callers must re-read and compare identity before/after native work; this is
// not permission to use a cached binding after primary failover/disconnect.
struct WindowsPrimaryVpnTransport {
    LocalAgentTunnelRoute route;
    VpnInstanceHandle instanceHandle{InvalidVpnInstanceHandle};
    std::uint64_t generation{0U};

    [[nodiscard]] bool operator==(const WindowsPrimaryVpnTransport&) const noexcept = default;
};

enum class WindowsDirectLanChoiceError : std::uint8_t {
    None, SelectionUnavailable, StageMismatch, ValidityUnavailable, DecryptionFailure, InvalidConfiguration,
};
struct WindowsSelectedDirectLanChoice {
    bool enabled{false};
    WireGuardEndpoint endpoint;
    WindowsDirectLanChoiceError error{WindowsDirectLanChoiceError::None};
};

struct WindowsLiveRoutingRulesRoles {
    bool nativeActive{false};
    bool nativeReserve{false};
    bool captureActive{false};
    bool captureReserve{false};
    std::function<bool()> validateNativeHealth;
};

class WindowsWireGuardSession final {
public:
    WindowsWireGuardSession(
        std::shared_ptr<
            const AgentEncryptionIdentityMaterial> identity,
        std::shared_ptr<IStageProfileJournal> stageJournal,
        std::shared_ptr<IWindowsWireGuardSessionJournal>
            sessionJournal,
        std::shared_ptr<IWindowsWireGuardAdapter> adapter,
        std::shared_ptr<IWindowsTunnelHealthProbe>
            healthProbe,
        std::shared_ptr<IWindowsWireGuardConnectWatchdog>
            connectWatchdog = {},
        std::shared_ptr<failover::INetworkScopeProvider>
            networkScopeProvider = {},
        std::shared_ptr<IProfileValidityClock>
            validityClock = {},
        std::function<bool()> releaseGlobalGuard = {},
        WindowsTunnelRouteReader tunnelRouteReader = {},
        std::shared_ptr<IWindowsWireGuardStandbyJournal>
            standbyJournal = {},
        WindowsWireGuardStandbyExecutor standbyExecutor = {},
        std::shared_ptr<IWindowsDiagnosticSteadyClock> diagnosticClock = {},
        WindowsForeignVpnRouteChecker foreignVpnRouteChecker = {},
        std::shared_ptr<IWindowsTunnelHealthProbe> standbyProbe = {},
        std::function<std::chrono::steady_clock::time_point()> connectMonotonicNow = {},
        WindowsWarmStandbyPolicy warmStandbyPolicy = WindowsWarmStandbyPolicy::Production);

    WindowsWireGuardSession(
        std::shared_ptr<
            const AgentEncryptionIdentityMaterial> identity,
        std::shared_ptr<IStageProfileJournal> stageJournal,
        std::shared_ptr<IWindowsWireGuardSessionJournal>
            sessionJournal,
        std::shared_ptr<VpnAdapterRegistry> adapters,
        std::shared_ptr<IWindowsTunnelHealthProbe>
            healthProbe,
        std::shared_ptr<IWindowsWireGuardConnectWatchdog>
            connectWatchdog = {},
        std::shared_ptr<failover::INetworkScopeProvider>
            networkScopeProvider = {},
        std::shared_ptr<IProfileValidityClock>
            validityClock = {},
        std::function<bool()> releaseGlobalGuard = {},
        WindowsTunnelRouteReader tunnelRouteReader = {},
        std::shared_ptr<IWindowsWireGuardStandbyJournal>
            standbyJournal = {},
        WindowsWireGuardStandbyExecutor standbyExecutor = {},
        std::shared_ptr<IWindowsDiagnosticSteadyClock> diagnosticClock = {},
        WindowsForeignVpnRouteChecker foreignVpnRouteChecker = {},
        std::shared_ptr<IWindowsTunnelHealthProbe> standbyProbe = {},
        std::function<std::chrono::steady_clock::time_point()> connectMonotonicNow = {},
        WindowsWarmStandbyPolicy warmStandbyPolicy = WindowsWarmStandbyPolicy::Production);

    WindowsWireGuardSession(
        const WindowsWireGuardSession&) = delete;
    WindowsWireGuardSession& operator=(
        const WindowsWireGuardSession&) = delete;

    ~WindowsWireGuardSession();

    // Only under the machine coordinator lock after CleanOpen proof. This
    // never recovers/stops a session or replaces the machine journals.
    [[nodiscard]] bool rebindCredentialScope(
        std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
        std::shared_ptr<IStageProfileJournal> journal,
        std::shared_ptr<IProfileValidityClock> clock) noexcept;

    // Configured once at service composition, before recovery or activation.
    // Resolves only signed LAN endpoints when restoring their physical policy.
    [[nodiscard]] bool setDirectLanEndpointResolver(
        std::shared_ptr<IWindowsWireGuardEndpointResolver> resolver) noexcept;
    [[nodiscard]] bool setInverseTunnelDnsReader(WindowsInverseTunnelDnsReader reader) noexcept;
    [[nodiscard]] bool setWarmStandbyHandoverCheck(
        std::function<WindowsWarmStandbyHandover()> check) noexcept;
    [[nodiscard]] bool setInverseTunnelRouteReader(WindowsInverseTunnelRouteReader reader) noexcept;
    [[nodiscard]] bool setCaptureRoutingPolicy(std::shared_ptr<const SplitTunnelPolicyStore> policy,
        bool captureHysteriaForLiveRules = false) noexcept;
    [[nodiscard]] bool setRoutingRulesDnsHandover(std::function<bool(bool native)> switchDns) noexcept;
    [[nodiscard]] std::optional<LocalAgentError> withLiveRoutingRulesRoles(
        const std::function<LocalAgentError(const WindowsLiveRoutingRulesRoles&)>& apply) noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    recover() noexcept;

    // Startup proves the same session and journal cleanup without granting a
    // global guard release. The service supplies the live WFP observation.
    [[nodiscard]] WindowsWireGuardSessionResult
    recoverForStartup(const std::function<bool()>& proveProtectionCleanup) noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult connect(
        const WindowsWireGuardSessionSelection& selection,
        const std::string& idempotencyKey);

    // Authenticated cancellation lane only. Neither entry point takes a
    // session mutex; reset is called before publishing the admitted request.
    void resetConnectCancellation() noexcept;
    void requestConnectCancellation() noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    disconnect(const std::string& idempotencyKey) noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    releaseProtection(const std::string& idempotencyKey) noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    handleEnvironmentEvents(
        const failover::NetworkChangeEvents& events) noexcept;

    [[nodiscard]] bool acknowledge(
        const std::string& idempotencyKey) noexcept;

    // Coordinator cleanup may be retried after a failed/recovered Connect or
    // with a new generation key. A clean existing receipt is authoritative;
    // do not require a Disconnect receipt for a tunnel that is already gone.
    [[nodiscard]] bool acknowledgeDisconnectedCleanup(
        const std::string& idempotencyKey) noexcept;

    [[nodiscard]] bool operationAwaitingAcknowledgement(
        const std::string& idempotencyKey) noexcept;

    [[nodiscard]] WindowsWireGuardSessionStatus
    status() noexcept;

    // A fresh-key replay of the exact connected selection needs no native or
    // protection transition. The caller still verifies owner and policy.
    [[nodiscard]] bool isDuplicateActiveConnect(const WindowsWireGuardSessionSelection& selection,
        const std::string& idempotencyKey) noexcept;

    // Read-only stage fence. A local source cannot replace admission while
    // any active, reserved, retired or unacknowledged session still owns it.
    [[nodiscard]] bool canReplaceLocalSourceStage() const noexcept;
    void stagedProfileChanged() noexcept;

    // StageLocalKeys may renew only the exact live own WG roster. This never
    // replaces the durable stage, its revision, routes, candidates or source.
    [[nodiscard]] LocalAgentResult renewOwnLocalNetworkLease(
        const StageProfileRequest& request) noexcept;
    [[nodiscard]] bool canRenewOwnLocalNetworkLease(
        const StageProfileRequest& request) const noexcept;

    [[nodiscard]] LocalAgentHealthResult
    health() noexcept;

    [[nodiscard]] LocalAgentTunnelRouteResult tunnelRoute() noexcept;
    [[nodiscard]] WindowsTrafficJournalBindingObservation trafficJournalBinding() const noexcept;

    [[nodiscard]] LocalAgentStandbyCapabilities
    extensionCapabilities() noexcept;

    // Admission must inspect this before inline split-policy/coordinator work.
    // It is immutable native composition state, independent of IPC payloads.
    [[nodiscard]] bool warmStandbyEnabled() const noexcept
    { return warmStandbyPolicy_ != WindowsWarmStandbyPolicy::ColdFailover; }

    [[nodiscard]] LocalAgentStandbyResult prepareStandby(
        const WindowsWireGuardSessionSelection& selection,
        const std::string& idempotencyKey) noexcept;

    [[nodiscard]] LocalAgentStandbyHealthResult standbyHealth(
        const std::optional<LocalAgentTunnelIdentity>& refreshIdentity = std::nullopt) noexcept;

    [[nodiscard]] LocalAgentPromotionResult promoteStandby(
        const LocalAgentTunnelIdentity& expectedActive,
        const LocalAgentTunnelIdentity& expectedReserve,
        const std::string& idempotencyKey) noexcept;

    [[nodiscard]] LocalAgentStandbyResult dropStandby(
        const LocalAgentTunnelIdentity& expectedReserve,
        const std::string& idempotencyKey) noexcept;

    [[nodiscard]] bool acknowledgeStandby(
        const std::string& idempotencyKey) noexcept;

    [[nodiscard]] bool standbyOperationAwaitingAcknowledgement(
        const std::string& idempotencyKey) noexcept;

    // Both primary locks are try-only: LAN runtime calls this while holding its
    // own lock, whereas primary guard release may call back into LAN status.
    // Busy is unavailable, never a wait or fallback to a physical interface;
    // `busy` tells it apart from a primary that is missing or unhealthy.
    // Reads/checkpoints validity and bounded OS evidence, but never tears down
    // a primary instance or invokes global/LAN guard release from this getter.
    [[nodiscard]] std::optional<WindowsPrimaryVpnTransport>
    primaryVpnTransport(bool* busy = nullptr) noexcept;

    [[nodiscard]] WindowsDiagnosticSessionCaptureResult captureConnectionDiagnosticBinding(
        const AuthenticatedDiagnosticActor&) noexcept;
    [[nodiscard]] WindowsDiagnosticSessionCaptureError connectionDiagnosticBindingCurrent(
        const AuthenticatedDiagnosticActor&, const WindowsConnectionDiagnosticBinding&) noexcept;
    [[nodiscard]] WindowsDiagnosticSessionRouteResult readConnectionDiagnosticRoute(
        const AuthenticatedDiagnosticActor&, const WindowsConnectionDiagnosticBinding&) noexcept;

    [[nodiscard]] bool recoveryCompleted() const noexcept;

    [[nodiscard]] std::optional<
        WindowsWireGuardSessionSelection>
    activeSelection() const noexcept;
    // Read-only restoration of the exact selected authenticated staged profile.
    // No new selection, validity extension or plaintext persistence is allowed.
    [[nodiscard]] WindowsSelectedDirectLanChoice selectedDirectLanChoice(
        const std::optional<WindowsWireGuardSessionSelection>& selection,
        const std::shared_ptr<IProfileValidityClock>& clock) const noexcept;
    // Native-only service observation: never uses DNS or egress probes.
    [[nodiscard]] protection::ConnectionReadinessEvidence protectionReadiness() noexcept;
    [[nodiscard]] bool protectionPayloadRetired() noexcept;

private:
    [[nodiscard]] std::shared_ptr<IVpnAdapter> adapterForCandidate(std::string_view protocol) const noexcept;
    [[nodiscard]] bool usesXray(const std::shared_ptr<IVpnAdapter>& adapter) const noexcept;
    [[nodiscard]] WindowsWireGuardSessionError beginOwnLocalNetworkLeaseLocked(
        const std::optional<OwnWireGuardLocalNetwork>& own) noexcept;
    [[nodiscard]] WindowsWireGuardSessionError checkOwnLocalNetworkLeaseLocked() noexcept;
    void retireRecoveredOwnLocalNetworkStageLocked() noexcept;
    [[nodiscard]] std::optional<OwnWireGuardLocalNetwork> ownLocalNetworkRenewalLocked(
        const StageProfileRequest& request) const noexcept;

    [[nodiscard]] std::optional<WindowsTunnelRouteAddresses> readTunnelRouteSnapshot(
        std::uint64_t interfaceLuid) const;
    [[nodiscard]] WindowsForeignVpnRoutePlan inverseForeignRoutePlan(WindowsForeignVpnRoutePlan plan,
        std::string_view candidateProtocol = {}) const;
    enum class GlobalGuardReleaseReason {
        FailedConnectTerminal,
        RecoveryCleanDisconnected,
    };

    // Releases the instance this session owns, or everything the adapter holds
    // when the session owns nothing. The second case is not a shortcut: a pool
    // holding a tunnel this session cannot name is exactly the state that must
    // not survive.
    [[nodiscard]] WindowsWireGuardAdapterResult
    releaseActiveInstanceLocked() noexcept;

    // Whether the adapter agrees that the instance this session named is the
    // one carrying `selection` on the interface the probe was armed for.
    [[nodiscard]] bool instanceBoundLocked(
        const WindowsWireGuardSessionSelection& selection)
        const noexcept;

    [[nodiscard]] bool reserveInstanceBoundLocked() const noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    armConnectWatchdogLocked(
        const StageProfileRequest& request,
        const WindowsWireGuardSessionSelection& selection,
        const std::string& idempotencyKey) noexcept;

    // readinessMissing: the connect watchdog's bitmask of readiness checks
    // that had not passed, logged with the failure (0: not applicable).
    [[nodiscard]] WindowsWireGuardSessionResult
    terminateConnectLocked(
        std::string idempotencyKey,
        WindowsWireGuardSessionError reason,
        bool prepared = false,
        std::uint64_t readinessMissing = 0U,
        WindowsWireGuardAdapterError nativeError = WindowsWireGuardAdapterError::None) noexcept;

    [[nodiscard]] WindowsWireGuardSessionError
    releaseGlobalGuardAfterDisconnectedFailureLocked(
        GlobalGuardReleaseReason reason,
        bool skipSuccessfulReleaseProtection = false,
        bool standbyCleanupProven = false,
        const std::function<bool()>* startupProtectionCleanup = nullptr) noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    recoverWithProtectionCleanup(const std::function<bool()>* startupProtectionCleanup) noexcept;

    [[nodiscard]] WindowsWireGuardSessionResult
    enforceContinuationLocked() noexcept;

    [[nodiscard]] WindowsWireGuardSessionError recordValidityFailureLocked(
        const WindowsWireGuardSessionSelection& selection,
        WindowsWireGuardSessionError failure) noexcept;

    [[nodiscard]] WindowsWireGuardSessionError checkProfileValidityLocked(
        bool newConnection) noexcept;

    [[nodiscard]] WindowsWireGuardSessionError admitStandbyProfileLocked(
        const StageProfileJournalRecord&, const WindowsWireGuardSessionSelection&,
        ProfileValidityLease&) noexcept;
    void reconcileProfileRefreshLocked(const StageProfileJournalRecord&);
    [[nodiscard]] bool reserveProfileSupersededLocked() const noexcept;
    [[nodiscard]] bool rebindReserveLocked(const StageProfileJournalRecord&);

    void reconcileStandbyWorkerLocked() noexcept;

    [[nodiscard]] bool standbyMutationOrDebtLocked()
        const noexcept;

    [[nodiscard]] LocalAgentStandbyStatus
    standbyStatusLocked(LocalAgentStandbyState state) const noexcept;

    [[nodiscard]] WindowsWireGuardAdapterResult
    dropReserveInstanceLocked() noexcept;
    void settleAbandonedStandbyCreationLocked() noexcept;

    // Stop completes every role's native/network cleanup before clearing the
    // standby WAL. An in-flight worker remains protected and is retried later.
    [[nodiscard]] WindowsWireGuardSessionResult
    finishStandbyStopLocked(bool finalizeJournal = true) noexcept;

    // A journal write can reach disk before its final metadata update fails.
    // Reconcile its authoritative selection only after all roles are removed.
    [[nodiscard]] WindowsWireGuardSessionResult
    finishUnpreparedStopLocked(const std::string& idempotencyKey) noexcept;

    [[nodiscard]]
    WindowsWireGuardConnectWatchdogDecision
    evaluateConnectWatchdog(
        std::uint64_t generation,
        std::string idempotencyKey,
        WindowsWireGuardSessionSelection selection,
        bool deadlineReached) noexcept;

    void invalidateConnectWatchdogLocked() noexcept;
    [[nodiscard]] bool ownerEntryReadyLocked(
        const WindowsWireGuardAdapterHealth& native) const noexcept;
    [[nodiscard]] bool reserveReadyForHandoverLocked() const noexcept;

    // Only existing primary owner observation paths invoke this native read.
    // C5 capture/fence/readback never calls it or refreshes its timestamp.
    [[nodiscard]] WindowsWireGuardAdapterHealth observeOwnerNativeHealthLocked() noexcept;
    [[nodiscard]] bool diagnosticEligibleLocked() const noexcept;

    mutable std::mutex lifecycleMutex_;
    mutable std::mutex stateMutex_;
    std::shared_ptr<const AgentEncryptionIdentityMaterial>
        identity_;
    std::shared_ptr<IStageProfileJournal> stageJournal_;
    std::shared_ptr<IWindowsWireGuardSessionJournal>
        sessionJournal_;
    std::shared_ptr<VpnAdapterRegistry> adapters_;
    std::shared_ptr<IWindowsWireGuardAdapter> adapter_;
    std::shared_ptr<IWindowsWireGuardEndpointResolver> directLanEndpointResolver_;
    std::string activeProtocol_;
    std::atomic<bool> journalDisconnecting_{false};
    std::shared_ptr<IWindowsTunnelHealthProbe>
        healthProbe_;
    std::shared_ptr<IWindowsTunnelHealthProbe> standbyProbe_;
    std::shared_ptr<IWindowsWireGuardConnectWatchdog>
        connectWatchdog_;
    // Native-only test seam for elapsed link budget. Signed validity and the
    // watchdog's independently enforced deadline retain their own clocks.
    std::function<std::chrono::steady_clock::time_point()> connectMonotonicNow_;
    std::shared_ptr<failover::INetworkScopeProvider>
        networkScopeProvider_;
    WindowsForeignVpnRouteChecker foreignVpnRouteChecker_;
    std::optional<WindowsForeignVpnRoutePlan> activeForeignVpnRoutePlan_;
    std::shared_ptr<IProfileValidityClock> ownLocalNetworkClock_;
    ProfileValidityLease validityLease_;
    struct OwnLocalNetworkLease {
        std::uint64_t expiresAtUnixSeconds{0U};
        std::uint64_t deadlineElapsedMilliseconds{0U};
        ProfileValidityClockSample lastSample;
    };
    std::optional<OwnLocalNetworkLease> ownLocalNetworkLease_;
    // Dynamic routing leases are never re-anchored from a recovered document.
    // The GUI must stage a new revision, normally control-only, then fetch a
    // fresh authenticated roster. No wall-clock correction can revive it.
    std::optional<WindowsWireGuardSessionSelection> recoveredOwnLocalNetworkStage_;
    bool ownLocalNetworkRecoveryUncertain_{false};
    std::optional<WindowsWireGuardSessionSelection> validityProfile_;
    // Last high water the protected journal accepted for this exact profile.
    struct JournalledValidity {
        static constexpr std::uint64_t IntervalSeconds = 10U;
        WindowsWireGuardSessionSelection profile;
        ProfileValidityClockSample checkpoint;

        [[nodiscard]] bool covers(const WindowsWireGuardSessionSelection& selection,
            const ProfileValidityClockSample& sample) const noexcept
        {
            return profile == selection && isElapsedProfileValidityAdvance(checkpoint, sample) &&
                sample.wallUnixSeconds - checkpoint.wallUnixSeconds < IntervalSeconds &&
                sample.elapsedMilliseconds - checkpoint.elapsedMilliseconds < IntervalSeconds * 1000U;
        }
    };
    std::optional<JournalledValidity> journalledValidity_;
    std::function<bool()> releaseGlobalGuard_;
    WindowsTunnelRouteReader tunnelRouteReader_;
    WindowsInverseTunnelDnsReader inverseTunnelDnsReader_;
    WindowsInverseTunnelRouteReader inverseTunnelRouteReader_;
    std::shared_ptr<const SplitTunnelPolicyStore> captureRoutingPolicy_;
    bool captureHysteriaForLiveRules_{false};
    std::function<bool(bool native)> routingRulesDnsHandover_;
    std::shared_ptr<IWindowsWireGuardStandbyJournal>
        standbyJournal_;
    WindowsWireGuardStandbyExecutor standbyExecutor_;
    const WindowsWarmStandbyPolicy warmStandbyPolicy_;
    [[nodiscard]] WindowsWarmStandbyHandover warmStandbyHandoverLocked() const noexcept;
    std::function<WindowsWarmStandbyHandover()> warmStandbyHandoverCheck_;
    std::shared_ptr<WindowsWireGuardStandbyAsyncState>
        standbyAsyncState_;
    std::optional<WindowsWireGuardSessionSelection>
        activeSelection_;
    struct CandidateBinding {
        std::string entryCode;
        std::string faultDomain;
        profile::CandidateTransport transport{};
        std::optional<std::array<std::uint8_t, 32>> configurationDigest;
    };
    CandidateBinding activeBinding_;
    CandidateBinding reserveBinding_;
    // The original Connect receipt remains replayable across an in-place rebind.
    std::uint64_t activeReceiptManifestVersion_{0U};
    std::uint64_t stagedManifestVersion_{0U};
    // The instance this session owns. Held alongside the selection because
    // the adapter can hold more than one: "the active tunnel" stopped being a
    // question the adapter could answer on its own.
    WindowsWireGuardInstanceHandle activeInstance_{
        InvalidWindowsWireGuardInstanceHandle};
    std::optional<std::string> activeNetworkScopeId_;
    std::optional<std::string> activeEndpointAddress_;
    std::optional<WindowsTunnelHealthProbeRequest>
        activeProbeRequest_;
    std::string activeConnectIdempotencyKey_;
    std::uint64_t roleGeneration_{0U};
    std::uint64_t activeGeneration_{0U};
    diagnostics::RequestTrace activeConnectTrace_;
    std::uint64_t activeRxBaseline_{0U};
    std::uint64_t activeTxBaseline_{0U};
    std::optional<LocalAgentTunnelIdentity> reserveIdentity_;
    std::shared_ptr<IWindowsWireGuardAdapter> reserveAdapter_;
    std::string reserveProtocol_;
    std::optional<std::string> reserveEndpointAddress_;
    WindowsWireGuardInstanceHandle reserveInstance_{
        InvalidWindowsWireGuardInstanceHandle};
    std::optional<WindowsTunnelHealthProbeRequest>
        reserveProbeRequest_;
    std::string reserveOperationKey_;
    std::uint64_t reserveWorkerGeneration_{0U};
    bool reservePreparing_{false};
    bool standbyProtectedTerminal_{false};
    std::optional<LocalAgentTunnelIdentity> retiredActiveIdentity_;
    std::shared_ptr<IWindowsWireGuardAdapter> retiredActiveAdapter_;
    WindowsWireGuardInstanceHandle retiredActiveInstance_{
        InvalidWindowsWireGuardInstanceHandle};
    std::uint64_t connectWatchdogGeneration_{0U};
    // When the current attempt's watchdog was armed (connectAttemptOverdue).
    std::chrono::steady_clock::time_point connectWatchdogArmedAt_{};
    std::optional<std::chrono::steady_clock::time_point> standbyHandoverDeadline_;
    std::optional<WindowsDiagnosticSteadyTime> unavailableUnderlayDeadline_;
    struct NativeReadbackFailures {
        WindowsDiagnosticSteadyTime first;
        WindowsDiagnosticSteadyTime last;
        unsigned samples{1U};
    };
    std::optional<NativeReadbackFailures> nativeReadbackFailures_;
    std::chrono::steady_clock::duration activeConnectGrace_{ConnectLinkDeadline};
    bool connectWatchdogPending_{false};
    bool connectHealthEstablished_{false};
    struct RetirementRetry {
        WindowsWireGuardSessionError reason;
        WindowsWireGuardAdapterError nativeError;
        WindowsDiagnosticSteadyTime nextAttempt;
    };
    std::optional<RetirementRetry> retirementRetry_;
    std::atomic_bool connectCancellationRequested_{false};
    WindowsWireGuardAdapterError terminalAdapterError_{WindowsWireGuardAdapterError::None};
    WindowsWireGuardSessionError terminalSessionError_{WindowsWireGuardSessionError::None};
    bool primaryTransportEligible_{false};
    bool primaryTransportAcknowledged_{false};
    std::string primaryTransportConnectKey_;
    bool recoveryCompleted_{false};
    std::shared_ptr<IWindowsDiagnosticSteadyClock> diagnosticClock_;
    std::uint64_t diagnosticSessionEpoch_{0U};
    std::optional<WindowsDiagnosticOwnerObservation> diagnosticOwnerObservation_;
    // Recent peer RX belongs to this exact active/watchdog/counter epoch;
    // observeOwnerNativeHealthLocked clears it when any binding changes.
    std::optional<WindowsDiagnosticSteadyTime> activePeerRxProofAt_;
    std::optional<WindowsDiagnosticSteadyTime> untrackedXrayReceiveAt_;
    struct PeerHandshakeObservation {
        traffic::TrafficCounterIdentity identity;
        std::uint64_t timestamp;
        std::uint64_t rx;
        std::uint64_t tx;
        WindowsDiagnosticSteadyTime firstObservedAt;
        WindowsDiagnosticSteadyTime lastReceiveAt;
        std::optional<WindowsDiagnosticSteadyTime> noReceiveSince;
    };
    std::optional<PeerHandshakeObservation> activePeerHandshake_;
    failover::PostOnlinePeerRxStall activePeerRxStall_;
    bool activePeerRxStalled_{false};
};

[[nodiscard]] std::string_view
windowsWireGuardSessionErrorCode(
    WindowsWireGuardSessionError error) noexcept;

} // namespace devour::agent

#endif
