#pragma once
#include "agent/WindowsClientUserScope.h"
#include "agent/windows/WindowsClientRuntimeTrust.h"

#ifdef _WIN32

#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/ConnectionDiagnosticService.h"
#include "agent/SplitTunnelPolicyStore.h"
#include "agent/StageProfileJournal.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "client/ClientRuntime.h"
#include "diagnostics/DiagnosticSpan.h"
#include "diagnostics/DiagnosticPhaseLog.h"

#include <chrono>
#include <array>
#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace devour::agent {

struct WindowsStandbyHealthLog {
    struct Observation {
        std::array<std::uint64_t, 17U> fields{};
        std::chrono::steady_clock::time_point loggedAt{};
    };
    std::array<std::optional<Observation>, 2U> last;
};

class WindowsTrafficJournalObserver;
namespace detail { class WindowsNamedPipeRequestQueue; }

enum class WindowsNamedPipeClientError {
    None,
    ConnectFailure,
    ServerIdentityRejected,
    HandshakeFailure,
    WriteFailure,
    ReadFailure,
    InvalidResponse,
    MismatchedResponse,
};

struct WindowsNamedPipeClientConfiguration {
    std::wstring pipeName;
    std::wstring expectedServerSid;
    std::string expectedServerImageSha256;
    std::chrono::milliseconds connectTimeout{5000};
    std::chrono::milliseconds requestTimeout{10000};
    std::chrono::milliseconds nativeConnectTimeout{LocalAgentNativeConnectBudget};
    std::chrono::milliseconds nativeCleanupTimeout{LocalAgentNativeCleanupBudget};
    bool enableEgressProof{false};
    bool enableNameRulesDnsState{false};
    bool enableInverseSplitTunnel{false};
    bool enableApplicationSplitTunnel{false};
    bool enableLiveRoutingRulesNegotiation{false};
    bool enableLiveApplicationPolicyNegotiation{false};
};

class WindowsNamedPipeAgentClient final
    : public ILocalAgentClient {
public:
    explicit WindowsNamedPipeAgentClient(
        WindowsNamedPipeClientConfiguration configuration);

    [[nodiscard]] LocalAgentCapabilities capabilities() override;
    [[nodiscard]] std::uint64_t serviceProcess() const override;

    [[nodiscard]] AgentEncryptionIdentityResult
    encryptionIdentity() override;

    [[nodiscard]] LocalAgentResult stageProfile(
        StageProfileRequest request) override;

    [[nodiscard]] LocalAgentResult stageLocalKeys(StageProfileRequest request) override;

    [[nodiscard]] LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey) override;
    [[nodiscard]] LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection, std::string, SplitTunnelPolicy) override;
    [[nodiscard]] LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection, std::string, SplitTunnelPolicy,
        std::optional<protection::Generation>) override;

    [[nodiscard]] LocalAgentSessionResult disconnectSession(
        std::string idempotencyKey) override;

    [[nodiscard]] LocalAgentResult cancelConnect() override;

    [[nodiscard]] LocalAgentSessionResult releaseProtection(
        std::string idempotencyKey) override;

    [[nodiscard]] LocalAgentSessionResult
    sessionStatus() override;

    [[nodiscard]] LocalAgentHealthResult
    sessionHealth() override;

    [[nodiscard]] LocalAgentHealthResult
    counterHealth() override;

    [[nodiscard]] LocalAgentTunnelRouteResult tunnelRoute() override;
    [[nodiscard]] ConnectionDiagnosticCapabilities diagnosticCapabilities() override;
    [[nodiscard]] DiagnosticStartResult startConnectionDiagnostic(OpaqueOperationId operation) override;
    [[nodiscard]] DiagnosticPollResult pollConnectionDiagnostic(OpaqueJobId job) override;
    [[nodiscard]] DiagnosticCancelResult cancelConnectionDiagnostic(OpaqueJobId job) override;
    [[nodiscard]] LocalAgentTunnelRouteResult diagnosticTunnelRoute() override;
    [[nodiscard]] ProtectionSnapshot protectionStatus() override;
    [[nodiscard]] ProtectionSnapshot protectionStatusForExplicitStart() override;
    [[nodiscard]] ProtectionSnapshot protectionStatusForOwnerRelease() override;
    [[nodiscard]] ProtectionSnapshot protectionStatusForReconnect(protection::Generation) override;
    [[nodiscard]] bool ownerReleaseStatusCapabilityRefused() const noexcept override
    { return ownerReleaseStatusCapabilityRefused_; }
    [[nodiscard]] UpdatePrepareResult prepareUpdate(const UpdatePrepareRequest&);
    [[nodiscard]] ProtectionSnapshot mutateProtection(
        ProtectionOperation, ProtectionMutation, std::string idempotencyKey) override;
    [[nodiscard]] bool protectionMutationCapabilityRefused() const noexcept override
    { return protectionMutationCapabilityRefused_; }
    [[nodiscard]] LocalAgentStandbyCapabilities
    extensionCapabilities() override;
    [[nodiscard]] LocalAgentStandbyResult prepareStandby(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey) override;
    [[nodiscard]] LocalAgentStandbyResult prepareStandby(
        LocalAgentSessionSelection, std::string, SplitTunnelPolicy) override;
    [[nodiscard]] LocalAgentStandbyHealthResult
    standbyHealth() override;
    void refreshStandbyEgressProof(const LocalAgentTunnelIdentity&) override;
    [[nodiscard]] LocalAgentPromotionResult promoteStandby(
        LocalAgentTunnelIdentity expectedActive,
        LocalAgentTunnelIdentity expectedReserve,
        std::string idempotencyKey) override;
    [[nodiscard]] LocalAgentStandbyResult dropStandby(
        LocalAgentTunnelIdentity expectedReserve,
        std::string idempotencyKey) override;
    [[nodiscard]] LocalAgentResult setSplitTunnelPolicy(SplitTunnelPolicy policy) override;

    [[nodiscard]] OpenVpnLanStatus openVpnLanStatus() override;
    [[nodiscard]] OpenVpnLanStatus connectOpenVpnLan(
        OpenVpnLanConnectRequest request, std::string idempotencyKey) override;
    [[nodiscard]] OpenVpnLanStatus disconnectOpenVpnLan(std::string idempotencyKey) override;
    [[nodiscard]] OpenVpnLanStatus releaseOpenVpnLanProtection(std::string idempotencyKey) override;

    [[nodiscard]] WindowsNamedPipeClientError lastError() const noexcept;

private:
    [[nodiscard]] LocalAgentSessionResult connectSessionImpl(
        LocalAgentSessionSelection, std::string, SplitTunnelPolicy,
        std::optional<protection::Generation>);
    [[nodiscard]] bool supportsEgressProof();
    [[nodiscard]] bool supportsInverseSplitTunnel(bool requireReady = true);
    [[nodiscard]] bool supportsApplicationSplitTunnel(bool requireReady = true,
        LocalAgentCapabilities* capabilities = nullptr);
    [[nodiscard]] std::optional<TrafficJournalSnapshot> trafficJournal(const TrafficJournalQuery& query) override;
    [[nodiscard]] LocalAgentError setDiagnosticsLogging(bool enabled) override;
    [[nodiscard]] LocalAgentError eraseDiagnosticLog() override;
    std::atomic<int> egressProofSupport_{-1};
    std::atomic<std::chrono::steady_clock::time_point> retryStandbyProofExtensionAt_{};
    std::atomic<LocalAgentStandbyProofDetails> standbyProofDetails_{LocalAgentStandbyProofDetails::Kind};
    std::atomic<std::chrono::steady_clock::time_point> retryNameRulesDnsExtensionAt_{};
    std::atomic<bool> liveRoutingRulesObserved_{false};
    std::atomic<bool> liveApplicationPolicyExtensionUnavailable_{false};
    std::atomic<bool> applicationPolicyMayBeRetained_{false};
    std::atomic<bool> applicationSplitExtensionSupported_{false};
    struct TimedRequestContext : LocalAgentRequestContext {
        std::chrono::steady_clock::time_point deadline;
        LocalAgentCommand command{LocalAgentCommand::Capabilities};
        const LocalAgentSessionSelection* standbySelection{};
        bool keepDiagnosticDetail{false};
    };
    [[nodiscard]] std::optional<LocalAgentWireResponse> readStandbyProof(
        const TimedRequestContext& context, const LocalAgentTunnelIdentity* expectedReserve = nullptr);
    [[nodiscard]] std::optional<LocalAgentWireResponse> call(
        LocalAgentWireBytes frame,
        const TimedRequestContext& context,
        std::optional<std::chrono::steady_clock::time_point> diagnosticDeadline = std::nullopt,
        bool protectionLane = false,
        bool cancellationLane = false,
        LocalAgentError* admissionError = nullptr,
        bool protectionModeLane = false,
        bool* policyOutcomeUnknown = nullptr);

    [[nodiscard]] TimedRequestContext requestContext(
        std::string idempotencyKey,
        LocalAgentCommand command = LocalAgentCommand::Capabilities);

    [[nodiscard]] TimedRequestContext diagnosticRequestContext(const ConnectionDiagnosticIpcBudget& budget);

    [[nodiscard]] OpenVpnLanStatus lanResponse(std::optional<LocalAgentWireResponse> response);
    [[nodiscard]] ConnectionDiagnosticJobResult diagnosticResponse(std::optional<LocalAgentWireResponse> response);

    WindowsNamedPipeClientConfiguration configuration_;
    std::shared_ptr<detail::WindowsNamedPipeRequestQueue> ordinaryQueue_;
    client::OpenSslRequestIdGenerator requestIds_;
    std::mutex standbyDiagnosticsMutex_;
    std::uint64_t standbyCandidateFingerprint_{};
    std::uint64_t standbyProtocolCode_{};
    WindowsStandbyHealthLog standbyHealthLog_;
    std::mutex connectCancellationMutex_;
    std::string activeConnectKey_;
    bool activeConnectCancellationRequested_{false};
    bool ownerReleaseStatusCapabilityRefused_{false};
    bool protectionMutationCapabilityRefused_{false};
    std::atomic<WindowsNamedPipeClientError> lastError_{
        WindowsNamedPipeClientError::None};
};

// Shared by primary and protection lanes. Publication occurs only inside the
// protection-admitted Connect callback. Neither lane stores a session here.
// Native callbacks must only reset/set lock-free cancellation signals.
class WindowsNamedPipeConnectCancellation final {
public:
    WindowsNamedPipeConnectCancellation(std::function<void()> reset, std::function<void()> cancel,
        std::function<std::chrono::steady_clock::time_point()> now = [] { return std::chrono::steady_clock::now(); });
    [[nodiscard]] bool begin(const AuthenticatedDiagnosticActor&, std::string_view connectKey);
    void finish(std::string_view connectKey) noexcept;
    [[nodiscard]] LocalAgentError cancel(const AuthenticatedDiagnosticActor&, std::string_view connectKey) noexcept;
private:
    std::mutex mutex_;
    AuthenticatedDiagnosticActor actor_;
    std::string connectKey_;
    std::function<void()> reset_;
    std::function<void()> cancel_;
    std::function<std::chrono::steady_clock::time_point()> now_;
    AuthenticatedDiagnosticActor pendingActor_;
    std::string pendingKey_;
    std::string completedKey_;
    std::chrono::steady_clock::time_point pendingUntil_{};
    bool cancelled_{false};
};

struct WindowsNamedPipeServerConfiguration {
    std::wstring pipeName;
    std::wstring allowedClientSid;
    std::string allowedClientImageSha256;
    LocalAgentCapabilities capabilities;
    std::optional<AgentEncryptionIdentityMaterial>
        encryptionIdentityMaterial;
    std::shared_ptr<IStageProfileJournal> stageJournal;
    std::shared_ptr<WindowsWireGuardSession> session;
    std::chrono::milliseconds acceptTimeout{10000};
    std::chrono::milliseconds requestTimeout{10000};
    std::chrono::milliseconds maximumDeadlineHorizon{30000};
    std::chrono::milliseconds nativeConnectTimeout{LocalAgentNativeConnectBudget};
    std::chrono::milliseconds nativeCleanupTimeout{LocalAgentNativeCleanupBudget};
    // True once the service was told to stop. A client that stopped answering
    // then has a short grace left instead of the whole request budget.
    std::function<bool()> stopping;
    std::shared_ptr<IProfileValidityClock> validityClock;
    std::shared_ptr<IOpenVpnLanSession> openVpnLanSession;
    // Owner-bound by an admitted Connect/Prepare, read at network commit.
    std::shared_ptr<SplitTunnelPolicyStore> splitTunnelPolicy;
    // Advertise only after the persistent DNS, route and no-leak guard
    // composition is healthy. The callback runs under protection admission.
    bool enableInverseSplitTunnel{false};
    // Readiness can fail while explicit owner Off remains available for repair.
    std::function<bool()> inverseSplitTunnelReady;
    std::function<LocalAgentError(const AuthenticatedDiagnosticActor&, const SplitTunnelPolicy&, bool explicitPolicyUpdate)> applyInverseSplitPolicy;
    std::function<bool(const SplitTunnelPolicy&, ProtocolEngineKind, bool standby)> prepareRoutingRules;
    bool enableLiveRoutingRules{false};
    bool enableLiveApplicationPolicy{false};
    std::function<bool()> liveApplicationPolicyReady;
    std::function<void()> abandonRoutingRulesDns;
    bool enableApplicationSplitTunnel{false};
    bool enableWireGuardApplicationSplitTunnel{false};
    bool enableHysteria2Capture{false};
    bool enableAmneziaWireGuardApplicationSplitTunnel{false};
    std::function<bool()> applicationSplitTunnelReady;
    // A separate authenticated pipe lane must never recover or control primary VPN state.
    bool openVpnLanCommandsOnly{false};
    // Independent authenticated escape lane; no profile/session ownership.
    bool protectionCommandsOnly{false};
    // Owner Status/Stop has its own worker; mode/native mutations cannot enter.
    bool ownerReleaseCommandsOnly{false};
    // Mode work may wait for the coordinator without occupying owner Stop.
    bool protectionModeCommandsOnly{false};
    // Only exact-key cancellation; independent even of a pending mode change.
    bool cancelCommandsOnly{false};
    std::shared_ptr<IConnectionDiagnosticService> connectionDiagnostics;
    std::shared_ptr<IProtectionControl> protectionControl;
    std::shared_ptr<WindowsNamedPipeConnectCancellation> connectCancellation;
    std::shared_ptr<AuthenticatedUpdatePrepareService> updatePrepare;
    std::function<bool()> updateAllowsMachineMutation;
    std::function<bool(const AgentProfileCandidate&)> credentialAdmissionAvailable;
    std::uint64_t diagnosticAuthorizationEpoch{1U};
    std::shared_ptr<IWindowsClientUserScopes> userScopes;
    std::shared_ptr<const AgentEncryptionIdentityMaterial> sharedEncryptionIdentity;
    std::function<bool(const AuthenticatedDiagnosticActor&,std::string_view)> sealUpdateUserPolicy;
    // Runs only after held-actor/current-policy admission and frame decode,
    // before native command dispatch. Pending network changes remain a fence
    // even when optional service-loop maintenance is deferred for first proof.
    std::function<bool(LocalAgentCommand)> validateEnvironmentBeforeRequest;
    // Optional A8 trust is shared by every lane; absence preserves GUI-only admission.
    std::shared_ptr<WindowsClientRuntimeTrustState> runtimeTrust;
    std::shared_ptr<WindowsTrafficJournalObserver> trafficJournal;
    // Applies and stores the user's diagnostic log switch.
    std::function<bool(bool enabled)> setDiagnosticsLogging;
    // Deletes the agent's log files without changing that choice.
    std::function<bool()> eraseDiagnosticLog;
    // Read-only publication for the current active path.
    std::function<LocalAgentNameRulesDnsState()> nameRulesDnsState;
};

enum class WindowsNamedPipeServerResult {
    Served,
    TimedOut,
    Unauthorized,
    InvalidRequest,
    IoFailure,
};

class WindowsNamedPipeAgentServer final {
public:
    explicit WindowsNamedPipeAgentServer(
        WindowsNamedPipeServerConfiguration configuration);

    [[nodiscard]] WindowsNamedPipeServerResult serveOne();
    [[nodiscard]] bool prepareListener();
    [[nodiscard]] std::uint32_t listenerError() const noexcept { return listenerError_; }
    [[nodiscard]] bool firstProofHasPriority() const noexcept;

    [[nodiscard]] std::size_t stagedProfileCount() const noexcept;

private:
    friend class WindowsNamedPipeAgentServerTestFixture; // Offline dispatch fixture; never opens a pipe.
    struct IdempotencyRecord {
        LocalAgentPayloadDigest digest{};
        LocalAgentError result{LocalAgentError::Rejected};
    };

    struct PendingAcknowledgement {
        enum class Kind {
            StageProfile,
            SessionOperation,
            StandbyOperation,
            OpenVpnLanOperation,
        };

        Kind kind{Kind::StageProfile};
        std::string idempotencyKey;
        LocalAgentPayloadDigest digest{};
    };

    [[nodiscard]] LocalAgentWireResponse handle(
        LocalAgentWireRequest request, const AuthenticatedDiagnosticActor& actor,
        const protection::Generation& capturedGeneration = {},
        const WindowsAgentCallerCapture* callerTrust = nullptr);
    [[nodiscard]] LocalAgentWireResponse handleLegacy(LocalAgentWireRequest& request);

    [[nodiscard]] bool decryptStage(
        const StageProfileRequest& request) const;

    [[nodiscard]] LocalAgentSessionError recoverJournal() noexcept;
    [[nodiscard]] bool revalidateRecoveredClock(StageProfileJournalRecord& record) noexcept;
    [[nodiscard]] const AgentEncryptionIdentityMaterial* identityMaterial() const noexcept;
    [[nodiscard]] bool publishListener();
    void refreshListenerSecurity();

    WindowsNamedPipeServerConfiguration configuration_;
    ProfileValidityLease validityLease_;
    std::unordered_map<std::string, IdempotencyRecord>
        idempotency_;
    std::optional<StageProfileRequest> stagedProfile_;
    std::uint64_t standbyDiagnosticCandidate_{};
    std::uint64_t standbyDiagnosticProtocol_{};
    WindowsStandbyHealthLog standbyHealthLog_;
    std::optional<PendingAcknowledgement>
        pendingAcknowledgement_;
    // The response slot above is reset for each IPC. Keep a live process's
    // stage ACK barriers across failed delivery, reads, rejected successors
    // and user-scope switches. Owning journal keys retain stable identities;
    // a new process deliberately starts without these barriers.
    std::unordered_map<std::shared_ptr<IStageProfileJournal>, PendingAcknowledgement>
        awaitingStageAcknowledgements_;
    // Resolving a user on each request still checks current authorization, but
    // replaying that user's optional stage is a scope transition, not an IPC
    // prerequisite. Hold the scope so pointer identity cannot be recycled.
    std::shared_ptr<const WindowsClientUserScope> restoredScope_;
    LocalAgentSessionError stageRecoveryError_{LocalAgentSessionError::None};
    std::shared_ptr<void> preparedListener_;
    std::wstring listenerSecuritySddl_;
    std::uint32_t listenerError_{};
    bool listenerPreparedForAccept_{false};
    std::chrono::steady_clock::time_point listenerPreparationStarted_{}, listenerPreparedAt_{};
    std::chrono::steady_clock::time_point previousServeEnded_{}, firstProofPriorityUntil_{};
    diagnostics::RequestTrace previousRequestTrace_;
    std::array<diagnostics::PollLog, 16U> requestPollLog_;
};

[[nodiscard]] bool isValidLocalPipeName(
    const std::wstring& pipeName) noexcept;

namespace detail {
[[nodiscard]] bool isInstalledWindowsAgentPipe(std::wstring_view name, std::wstring_view serverSid) noexcept;
[[nodiscard]] bool windowsAgentPipeBindFailed(std::uint32_t serviceState, std::uint32_t win32Exit,
    std::uint32_t serviceExit) noexcept;
}

} // namespace devour::agent

#endif
