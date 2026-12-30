#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/ProfileValidityProof.h"
#include "agent/WindowsClientUserContract.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsSplitPolicyDiagnostics.h"
#include "agent/windows/WindowsNamedPipeRequestQueue.h"
#include "agent/windows/WindowsWireGuardRoutingRules.h"

#ifdef _WIN32

#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/windows/WindowsAgentBootstrap.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsPipeIoRetention.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <atomic>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <unordered_map>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::wstring_view PipePrefix =
    LR"(\\.\pipe\Devour.)";
constexpr std::size_t MaximumPipeNameCharacters = 128U;
constexpr DWORD PipeBufferBytes = 64U * 1024U;
// FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. Clients only need
// read access and ordinary writes to the stream.
constexpr DWORD PipeClientAccess = FILE_GENERIC_READ | FILE_WRITE_DATA;
static_assert(PipeClientAccess == 0x0012008bU);
constexpr DWORD MaximumRetainedPipeIo = 8U;
constexpr DWORD MaximumPipeInstances = MaximumRetainedPipeIo + 2U;

// All client objects targeting one local ordinary pipe share pending admission.
// Weak entries avoid retaining a pipe's scheduling state after its last call.
// The registry lock is never held across transport or native/service work.
[[nodiscard]] std::shared_ptr<detail::WindowsNamedPipeRequestQueue> ordinaryRequestQueue(
    const std::wstring& pipeName)
{
    static std::mutex mutex;
    static std::unordered_map<std::wstring, std::weak_ptr<detail::WindowsNamedPipeRequestQueue>> queues;
    std::lock_guard lock(mutex);
    // Bound the registry across clients which use transient synthetic pipes.
    std::erase_if(queues, [](const auto& entry) { return entry.second.expired(); });
    auto normalized = pipeName;
    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
        [](const wchar_t ch) { return ch >= L'A' && ch <= L'Z'
            ? static_cast<wchar_t>(ch + (L'a' - L'A')) : ch; });
    auto& weak = queues[normalized];
    auto queue = weak.lock();
    if (!queue) { queue = std::make_shared<detail::WindowsNamedPipeRequestQueue>(); weak = queue; }
    return queue;
}

// Stable numeric StageProfile refusal stages; never include request data.
enum class StageProfileFailure : std::uint64_t {
    Deadline = 1U, MissingPayload, IdempotencyKey, Digest, JournalUnavailable,
    LocalSourceLease, CurrentAuthority, ManagedFloorLoad, ManagedAuthority,
    StoredValidity, ValidityAdmission, InvalidateValidity, ObsoleteReceipt,
    ReplayCheckpoint, ReplayResult, ReplayDigest, Decryption, JournalPrepare,
    MarkApplied, Abandon, PostApplyValidity, PostApplyInvalidate, ProtectionAdmission,
    SplitPolicy,
};

void recordStageProfileFailure(const LocalAgentCommand command, const LocalAgentError error,
    const StageProfileFailure failure, const std::uint64_t detail = 0U) noexcept
{
    if ((command != LocalAgentCommand::StageProfile && command != LocalAgentCommand::StageLocalKeys) ||
        (error != LocalAgentError::InvalidRequest && error != LocalAgentError::Rejected)) return;
    diagnostics::record(diagnostics::Event::AgentCommandResult, {
        {diagnostics::Field::Command, static_cast<std::uint64_t>(command)},
        {diagnostics::Field::Operation, 3U},
        {diagnostics::Field::Error, static_cast<std::uint64_t>(error)},
        {diagnostics::Field::StageProfileFailure, static_cast<std::uint64_t>(failure)},
        {diagnostics::Field::GuardError, detail},
    });
}

struct StageProfileFailureScope {
    LocalAgentCommand command;
    const LocalAgentWireResponse& response;
    StageProfileFailure failure{StageProfileFailure::MissingPayload};
    std::uint64_t detail{0U};
    ~StageProfileFailureScope() { recordStageProfileFailure(command, response.error, failure, detail); }
};

[[nodiscard]] bool isLanCommand(LocalAgentCommand command) noexcept
{
    return command == LocalAgentCommand::ConnectOpenVpnLan ||
        command == LocalAgentCommand::DisconnectOpenVpnLan ||
        command == LocalAgentCommand::OpenVpnLanStatus ||
        command == LocalAgentCommand::ReleaseOpenVpnLanProtection;
}

struct LanAcknowledgementScope {
    std::shared_ptr<IOpenVpnLanSession> session;
    std::string key;
    bool acknowledged{false};
    ~LanAcknowledgementScope() {
        if (session && !acknowledged) session->abandon(key);
    }
};

struct WireBytesWiper {
    LocalAgentWireBytes& bytes;
    ~WireBytesWiper() { profile::secureWipe(bytes); }
};

[[nodiscard]] bool diagnosticMutation(LocalAgentCommand command) noexcept;

struct RequestDiagnostics {
    const std::shared_ptr<IWindowsClientUserScopes>& userScopes;
    std::chrono::steady_clock::time_point started{std::chrono::steady_clock::now()};
    std::uint64_t command{(std::numeric_limits<std::uint64_t>::max)()};
    WindowsNamedPipeServerResult result{WindowsNamedPipeServerResult::IoFailure};
    // Keep the thread-bound snapshot alive through the diagnostic count read.
    std::shared_ptr<void> policyScope;
    std::chrono::steady_clock::time_point listenerCreated{};
    std::chrono::steady_clock::time_point acceptStarted{};
    std::chrono::steady_clock::time_point accepted{};
    std::chrono::steady_clock::time_point decoded{};
    std::chrono::steady_clock::time_point policyBegun{}, actorCaptured{}, policyResolved{}, handshaken{};
    diagnostics::RequestTrace trace;
    WindowsProcessImageHashObservation imageObservation;
    std::chrono::steady_clock::time_point previousServeEnded{};
    diagnostics::RequestTrace previousTrace;
    diagnostics::PollLog* pollLog{};
    diagnostics::PollLog::Outcome pollOutcome{};
    bool forceDetail{false};
    std::optional<diagnostics::DiagnosticPhaseBatch> phaseBatch;

    ~RequestDiagnostics()
    {
        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - started).count();
        // Idle timeouts carry no request. Repeated polls summarize admitted
        // latency, excluding the time the listener spent waiting for a caller.
        constexpr std::uint64_t NoCommand = (std::numeric_limits<std::uint64_t>::max)();
        if (result == WindowsNamedPipeServerResult::TimedOut && command == NoCommand) return;
        if (pollLog) {
            const bool transportFailure = result != WindowsNamedPipeServerResult::Served;
            pollOutcome.back() = static_cast<std::uint64_t>(result);
            const bool keep = forceDetail || transportFailure || phaseBatch->required();
            if (!pollLog->recordDetail(pollOutcome, now, now - accepted, command, {}, keep,
                    diagnostics::PollLog::PeriodicRecord::SummaryOnly)) {
                phaseBatch->discard();
                return;
            }
        }
        if (decoded != std::chrono::steady_clock::time_point{}) {
            if (previousServeEnded != std::chrono::steady_clock::time_point{})
                diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                    diagnostics::SpanPhase::ServiceInterServe, previousTrace, previousServeEnded, acceptStarted);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::ListenerCreate, trace, started, listenerCreated);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::Accept, trace, acceptStarted, accepted);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::Admission, trace, accepted, decoded);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::PipePolicyResolve, trace, accepted, policyBegun);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::PipeActorCapture, trace, policyBegun, actorCaptured);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::PipePolicyResolve, trace, actorCaptured, policyResolved);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::PipeHandshake, trace, policyResolved, handshaken);
            diagnostics::recordSpan(diagnostics::Event::AgentRequestSpan,
                diagnostics::SpanPhase::PipeFrameDecode, trace, handshaken, decoded);
            diagnostics::record(diagnostics::Event::AgentRequestSpan, {
                {diagnostics::Field::RequestCorrelation, trace.correlation},
                {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
                {diagnostics::Field::Command, trace.command},
                {diagnostics::Field::SpanPhase, static_cast<std::uint64_t>(diagnostics::SpanPhase::PipeActorCapture)},
                {diagnostics::Field::DurationMicroseconds, 0U},
                {diagnostics::Field::ElapsedMicroseconds, diagnostics::spanMicroseconds(actorCaptured - started)},
                {diagnostics::Field::Operation, 801U},
                {diagnostics::Field::Count, imageObservation.bytesRead},
                {diagnostics::Field::RetryAttempt, imageObservation.hashes},
                {diagnostics::Field::Ready, imageObservation.cacheHits},
            });
        }
        diagnostics::record(diagnostics::Event::AgentRequestResult, {
            {diagnostics::Field::Command, command},
            {diagnostics::Field::Error, static_cast<std::uint64_t>(result)},
            {diagnostics::Field::DurationMilliseconds, static_cast<std::uint64_t>((std::max)(std::int64_t{0}, elapsed))},
            {diagnostics::Field::UserPolicyEvaluations, userScopes ? userScopes->requestPolicyEvaluationCount() : 0U},
            {diagnostics::Field::RequestCorrelation, trace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
            {diagnostics::Field::RequestDurationMicroseconds, accepted == std::chrono::steady_clock::time_point{}
                ? 0U : diagnostics::spanMicroseconds(std::chrono::steady_clock::now() - accepted)},
        });
    }

    [[nodiscard]] WindowsNamedPipeServerResult finish(const WindowsNamedPipeServerResult value) noexcept
    {
        result = value;
        return value;
    }
};

[[nodiscard]] bool diagnosticMutation(const LocalAgentCommand command) noexcept
{
    return command == LocalAgentCommand::StageProfile || command == LocalAgentCommand::StageLocalKeys ||
        command == LocalAgentCommand::ConnectSession ||
        command == LocalAgentCommand::CancelConnect ||
        command == LocalAgentCommand::DisconnectSession ||
        command == LocalAgentCommand::ReleaseProtection ||
        command == LocalAgentCommand::PrepareStandby ||
        command == LocalAgentCommand::PromoteStandby ||
        command == LocalAgentCommand::DropStandby ||
        (isLanCommand(command) && command != LocalAgentCommand::OpenVpnLanStatus);
}

[[nodiscard]] bool requestMutatesState(const LocalAgentCommand command) noexcept
{
    const auto category = windowsUserCommandForAgentCommand(command);
    return command != LocalAgentCommand::Capabilities &&
        command != LocalAgentCommand::EgressProofCapabilities &&
        command != LocalAgentCommand::SplitTunnelCapabilities &&
        command != LocalAgentCommand::ApplicationSplitTunnelCapabilities &&
        command != LocalAgentCommand::ExtensionCapabilities &&
        command != LocalAgentCommand::ProtectionStatus &&
        command != LocalAgentCommand::ReconnectProtectionStatus &&
        category != WindowsUserCommand::ScopeIdentity && category != WindowsUserCommand::ReadNetwork;
}

// Protection admission precedes legacy session dispatch. Its modern payload is
// kept intact on the wire, but legacy callers must not mistake the absence of a
// session payload for an error-free disconnected session.
[[nodiscard]] LocalAgentError protectionLocalError(
    const protection::ProtectionError error) noexcept
{
    using E = protection::ProtectionError;
    switch (error) {
    case E::None: return LocalAgentError::None;
    case E::Unauthorized: return LocalAgentError::AuthenticationRequired;
    case E::ProfileExpired: return LocalAgentError::ProfileExpired;
    case E::ClockUntrusted: return LocalAgentError::ClockUntrusted;
    case E::Unavailable:
    case E::StrictPauseUnavailable: return LocalAgentError::CapabilityUnavailable;
    default: return LocalAgentError::Rejected;
    }
}

[[nodiscard]] LocalAgentSessionError protectionSessionError(
    const protection::ProtectionError error) noexcept
{
    using E = protection::ProtectionError;
    switch (error) {
    case E::None: return LocalAgentSessionError::None;
    case E::ProfileExpired: return LocalAgentSessionError::ProfileExpired;
    case E::ClockUntrusted: return LocalAgentSessionError::ClockUntrusted;
    case E::CleanupRequired: return LocalAgentSessionError::CleanupFailure;
    case E::RecoveryRequired:
    case E::SafeModeActive:
    case E::NativeStageMismatch:
    case E::DurableWriteRequired: return LocalAgentSessionError::RecoveryRequired;
    case E::Unavailable: return LocalAgentSessionError::ProfileUnavailable;
    default: return LocalAgentSessionError::SelectionMismatch;
    }
}

[[nodiscard]] LocalAgentError effectiveResponseError(
    const LocalAgentWireResponse& response) noexcept
{
    if (response.error != LocalAgentError::None) return response.error;
    return response.protection ? protectionLocalError(response.protection->error)
                               : LocalAgentError::None;
}

[[nodiscard]] LocalAgentSessionResult legacySessionResponse(
    LocalAgentWireResponse& response) noexcept
{
    if (response.error != LocalAgentError::None) return {.error = response.error};
    if (response.protection && response.protection->error != protection::ProtectionError::None) {
        const auto code = [](const protection::ProtectionError error) -> const char* {
            using E = protection::ProtectionError;
            switch (error) {
            case E::Unavailable: return "protection_unavailable";
            case E::Unauthorized: return "protection_unauthorized";
            case E::MachineBusy: return "protection_machine_busy";
            case E::StaleGeneration: return "protection_stale_generation";
            case E::IdempotencyConflict: return "protection_idempotency_conflict";
            case E::InvalidDuration: return "protection_invalid_duration";
            case E::StrictPauseUnavailable: return "protection_strict_pause_unavailable";
            case E::ClockUntrusted: return "protection_clock_untrusted";
            case E::ProfileExpired: return "protection_profile_expired";
            case E::CleanupRequired: return "protection_cleanup_required";
            case E::DurableWriteRequired: return "protection_durable_write_required";
            case E::NativeStageMismatch: return "protection_native_stage_mismatch";
            case E::RecoveryRequired: return "protection_recovery_required";
            case E::SafeModeActive: return "protection_safe_mode_active";
            case E::CodecInvalid: return "protection_codec_invalid";
            case E::Overflow: return "protection_overflow";
            case E::None: return "";
            }
            return "";
        };
        return {.error = protectionLocalError(response.protection->error),
            .sessionError = protectionSessionError(response.protection->error),
            .adapterErrorCode = code(response.protection->error),
            .state = LocalAgentConnectionState::CleanupRequired};
    }
    if (response.session) return std::move(*response.session);
    return {.error = LocalAgentError::InvalidRequest};
}

[[nodiscard]] const LocalAgentHealthResult* healthReadResult(const LocalAgentCommand command,
    const LocalAgentWireResponse& response) noexcept
{
    if ((command == LocalAgentCommand::CounterHealth || command == LocalAgentCommand::EgressHealth) && response.counterHealth) return &*response.counterHealth;
    if (command == LocalAgentCommand::SessionHealth && response.health) return &*response.health;
    return nullptr;
}

// A refused or snapshot-less health read is a dead tunnel to the client. Keep
// the agent's reason so a switch it caused can be explained afterwards; plain
// HealthUnavailable (no path yet) stays quiet.
[[nodiscard]] bool failedHealthRead(const LocalAgentCommand command,
    const LocalAgentWireResponse& response) noexcept
{
    if (command != LocalAgentCommand::CounterHealth && command != LocalAgentCommand::EgressHealth && command != LocalAgentCommand::SessionHealth) return false;
    const auto* health = healthReadResult(command, response);
    return effectiveResponseError(response) != LocalAgentError::None || health == nullptr ||
        (!health->snapshot && (health->sessionError != LocalAgentSessionError::HealthUnavailable ||
            !health->adapterErrorCode.empty()));
}

[[nodiscard]] std::optional<std::size_t> requestPollSlot(const LocalAgentCommand command) noexcept
{
    switch (command) {
    case LocalAgentCommand::SessionStatus: return 0U;
    case LocalAgentCommand::SessionHealth: return 1U;
    case LocalAgentCommand::StandbyHealth: return 2U;
    case LocalAgentCommand::ProtectionStatus: return 3U;
    case LocalAgentCommand::CounterHealth: return 4U;
    case LocalAgentCommand::EgressHealth: return 5U;
    case LocalAgentCommand::StandbyHealthProof: return 6U;
    case LocalAgentCommand::ReconnectProtectionStatus: return 7U;
    case LocalAgentCommand::TrafficJournal: return 8U;
    case LocalAgentCommand::Capabilities: return 9U;
    case LocalAgentCommand::EgressProofCapabilities: return 10U;
    case LocalAgentCommand::SplitTunnelCapabilities: return 11U;
    case LocalAgentCommand::ApplicationSplitTunnelCapabilities: return 12U;
    case LocalAgentCommand::LiveRoutingRulesCapabilities: return 13U;
    case LocalAgentCommand::OpenVpnLanStatus: return 14U;
    case LocalAgentCommand::LiveApplicationPolicyCapabilities: return 15U;
    default: return std::nullopt;
    }
}

// Read-only questions the GUI repeats every second. They may share one recent
// native proof; see WindowsPeriodicObservationScope.
[[nodiscard]] constexpr bool isWindowsStatusPollCommand(const LocalAgentCommand command) noexcept
{
    switch (command) {
    case LocalAgentCommand::SessionStatus:
    case LocalAgentCommand::SessionHealth:
    case LocalAgentCommand::StandbyHealth:
    case LocalAgentCommand::ProtectionStatus:
    case LocalAgentCommand::CounterHealth:
    case LocalAgentCommand::EgressHealth:
    case LocalAgentCommand::StandbyHealthProof: return true;
    default: return false;
    }
}

[[nodiscard]] diagnostics::PollLog::Outcome requestPollOutcome(const LocalAgentCommand command,
    const LocalAgentWireResponse& response) noexcept
{
    diagnostics::PollLog::Outcome outcome{static_cast<std::uint64_t>(response.error)};
    if (response.capabilities) {
        const auto& status = *response.capabilities;
        outcome[1] = static_cast<std::uint64_t>(status.available) | (status.sessionCommandsAvailable << 1U) |
            (status.healthCommandAvailable << 2U);
        outcome[2] = status.protocolVersion;
        outcome[3] = status.maximumRequestBytes;
        if (status.profileBootId) outcome[4] = diagnostics::candidateFingerprint(*status.profileBootId);
        for (const auto& protocol : status.supportedProtocols)
            outcome[5] = (outcome[5] * 1099511628211ULL) ^ diagnostics::candidateFingerprint(protocol);
        for (const auto& protocol : status.unavailableProtocols)
            outcome[6] = (outcome[6] * 1099511628211ULL) ^ diagnostics::candidateFingerprint(protocol.protocol) ^
                diagnostics::candidateFingerprint(protocol.reasonCode);
    }
    if (response.egressProofCapabilities) outcome[1] = 1U + *response.egressProofCapabilities;
    if (response.inverseSplitTunnelCapabilities) outcome[1] = 1U + *response.inverseSplitTunnelCapabilities;
    if (response.applicationSplitTunnelCapabilities) outcome[1] = 1U + *response.applicationSplitTunnelCapabilities;
    if (response.liveRoutingRulesCapabilities) outcome[1] = 1U + *response.liveRoutingRulesCapabilities;
    if (response.liveApplicationPolicyCapabilities) outcome[1] = 1U + *response.liveApplicationPolicyCapabilities;
    if (response.applicationSplitTunnelProtocols) {
        outcome[3] = 1U;
        for (const auto& protocol : *response.applicationSplitTunnelProtocols)
            outcome[2] = (outcome[2] * 1099511628211ULL) ^ diagnostics::candidateFingerprint(protocol);
    }
    if (response.openVpnLanStatus) {
        const auto& status = *response.openVpnLanStatus;
        outcome[1] = static_cast<std::uint64_t>(status.error);
        outcome[2] = openVpnLanDiagnosticErrorCode(status.errorCode);
        outcome[3] = static_cast<std::uint64_t>(status.available) | (status.connected << 1U) | (status.cleanupRequired << 2U) |
            (status.protectionRetained << 3U) | (status.nativeAuthenticated << 4U);
        outcome[4] = status.interfaceLuid;
        for (const auto& route : status.routes)
            outcome[5] = (outcome[5] * 1099511628211ULL) ^ diagnostics::candidateFingerprint(route);
    }
    if (response.trafficJournal) {
        const auto& status = *response.trafficJournal;
        outcome[1] = status.enabled;
        outcome[2] = static_cast<std::uint64_t>(status.state);
        outcome[3] = status.generation;
        outcome[4] = diagnostics::candidateFingerprint(status.error);
    }
    if (response.protection) {
        const auto& status = *response.protection;
        outcome[1] = static_cast<std::uint64_t>(status.error);
        outcome[2] = status.generation.value;
        outcome[3] = static_cast<std::uint64_t>(status.phase);
        outcome[4] = static_cast<std::uint64_t>(status.mode);
        outcome[5] = static_cast<std::uint64_t>(status.observed);
        outcome[6] = status.available;
        outcome[7] = status.profileExpired;
        outcome[8] = status.lanRestoreRequired;
        outcome[9] = status.normalRequestReleased;
        outcome[10] = status.reconnectEpoch ? status.reconnectEpoch->value : 0U;
        outcome[11] = status.lastOwnerStop ? status.lastOwnerStop->value : 0U;
        outcome[12] = status.explicitStartAuthority ? status.explicitStartAuthority->value : 0U;
        outcome[13] = static_cast<std::uint64_t>(status.ownerStopCleanup);
        outcome[14] = diagnostics::candidateFingerprint({
            reinterpret_cast<const char*>(status.generation.machineSessionId.data()),
            status.generation.machineSessionId.size()});
    }
    if (response.session) {
        const auto& status = *response.session;
        outcome[1] = static_cast<std::uint64_t>(status.error);
        outcome[2] = static_cast<std::uint64_t>(status.sessionError);
        outcome[3] = static_cast<std::uint64_t>(status.state);
        outcome[4] = diagnostics::candidateFingerprint(status.adapterErrorCode);
        if (status.selection) {
            outcome[5] = diagnostics::candidateFingerprint(status.selection->candidateId);
            outcome[6] = status.selection->manifestVersion;
        }
    }
    const LocalAgentHealthSnapshot* snapshot = nullptr;
    if (const auto* health = healthReadResult(command, response)) {
        outcome[1] = static_cast<std::uint64_t>(health->error);
        outcome[2] = static_cast<std::uint64_t>(health->sessionError);
        outcome[4] = diagnostics::candidateFingerprint(health->adapterErrorCode);
        if (health->snapshot) snapshot = &*health->snapshot;
    } else if (response.standbyHealth) {
        const auto& standby = *response.standbyHealth;
        outcome[1] = static_cast<std::uint64_t>(standby.error);
        outcome[2] = static_cast<std::uint64_t>(standby.sessionError);
        outcome[3] = static_cast<std::uint64_t>(standby.status.state);
        outcome[4] = diagnostics::candidateFingerprint(standby.adapterErrorCode);
        if (standby.status.reserve) outcome[7] = standby.status.reserve->generation;
        if (standby.reserveHealth) snapshot = &*standby.reserveHealth;
    }
    if (snapshot) {
        outcome[5] = diagnostics::candidateFingerprint(snapshot->selection.candidateId);
        outcome[6] = snapshot->selection.manifestVersion;
        outcome[8] = 1U;
        outcome[9] = snapshot->engineHealthy | (snapshot->nativeAuthenticated << 1U) |
            (snapshot->rxObserved << 2U) | (snapshot->dnsHealthy << 3U) |
            (snapshot->egressProbeHealthy << 4U) | (snapshot->hardFailure << 5U) |
            (snapshot->peerStatisticsAvailable << 6U) | (snapshot->probeFresh << 7U);
        outcome[10] = snapshot->handshakeAgeBucket;
        outcome[11] = diagnostics::candidateFingerprint(snapshot->actualExitRegion);
        const auto& identity = snapshot->counterIdentity;
        outcome[12] = static_cast<std::uint64_t>(identity.provenance);
        outcome[13] = diagnostics::candidateFingerprint({
            reinterpret_cast<const char*>(identity.epoch.data()), identity.epoch.size()});
    }
    return outcome;
}

// Desktop discovery uses short-lived client facades, so their steady poll
// history belongs to the process. Separate the ordinary, owner and mode lanes.
bool recordClientPollDetail(const std::size_t slot, const bool modeLane,
    diagnostics::PollLog::Outcome outcome, const diagnostics::RequestTrace& trace,
    const std::wstring& pipeName, bool force) noexcept
{
    try {
        static std::mutex mutex;
        static std::array<std::array<diagnostics::PollLog, 16U>, 2U> polls;
        const std::unique_lock lock(mutex, std::try_to_lock);
        if (!lock.owns_lock()) return true;
        const auto now = diagnostics::SpanClock::now();
        outcome[16] = std::hash<std::wstring>{}(pipeName);
        return polls[modeLane][slot].recordDetail(outcome, now, now - trace.started, trace.command, {}, force,
            diagnostics::PollLog::PeriodicRecord::SummaryOnly);
    } catch (...) { return true; }
}

[[nodiscard]] diagnostics::StandbyPhase standbyPhase(const LocalAgentCommand command) noexcept
{
    using Phase = diagnostics::StandbyPhase;
    switch (command) {
    case LocalAgentCommand::PrepareStandby: return Phase::Prepare;
    case LocalAgentCommand::StandbyHealth: return Phase::Health;
    case LocalAgentCommand::StandbyHealthProof: return Phase::Proof;
    case LocalAgentCommand::DropStandby: return Phase::Drop;
    case LocalAgentCommand::PromoteStandby: return Phase::Promote;
    default: return Phase::None;
    }
}

[[nodiscard]] std::uint64_t standbyCandidateFingerprint(const LocalAgentSessionSelection* selection) noexcept
{
    return selection ? diagnostics::candidateFingerprint(selection->candidateId) : 0U;
}

[[nodiscard]] std::uint64_t standbyProtocolCode(const StageProfileRequest* profile,
    const LocalAgentSessionSelection* selection) noexcept
{
    if (!profile || !selection || profile->profileId != selection->profileId ||
        profile->deviceId != selection->deviceId || profile->manifestVersion != selection->manifestVersion)
        return 0U;
    const auto candidate = std::ranges::find(profile->candidates, selection->candidateId, &AgentProfileCandidate::id);
    if (candidate == profile->candidates.end()) return 0U;
    const auto* descriptor = findProtocolDescriptor(candidate->protocol);
    return descriptor ? static_cast<std::uint64_t>(descriptor->engine) + 1U : 0U;
}

[[nodiscard]] const LocalAgentSessionSelection* standbyResponseSelection(const LocalAgentWireResponse& response) noexcept
{
    const auto* status = response.standbyHealth ? &response.standbyHealth->status
        : response.standby ? &response.standby->status
        : response.promotion ? &response.promotion->status : nullptr;
    if (status && status->reserve) return &status->reserve->selection;
    return response.standbyHealth && response.standbyHealth->reserveHealth
        ? &response.standbyHealth->reserveHealth->selection : nullptr;
}

void recordStandbyResult(const diagnostics::StandbyPhase phase, const diagnostics::RequestTrace& trace,
    const std::uint64_t candidate, const std::uint64_t protocol, const LocalAgentWireResponse* response,
    WindowsStandbyHealthLog& healthLog,
    const WindowsNamedPipeClientError transport = WindowsNamedPipeClientError::None,
    LocalAgentError error = LocalAgentError::None) noexcept
{
    using Domain = diagnostics::StandbyErrorDomain;
    using Reason = diagnostics::StandbyReason;
    using State = LocalAgentStandbyState;
    using Phase = diagnostics::StandbyPhase;
    using diagnostics::Field;
    if (phase == Phase::None) return;

    const LocalAgentStandbyStatus* status = nullptr;
    const LocalAgentHealthSnapshot* snapshot = nullptr;
    auto session = LocalAgentSessionError::None;
    auto protectionError = protection::ProtectionError::None;
    std::uint64_t adapter = 0U;
    if (response) {
        error = effectiveResponseError(*response);
        if (response->protection) protectionError = response->protection->error;
        const auto readResult = [&](const auto& result) {
            if (error == LocalAgentError::None) error = result.error;
            session = result.sessionError;
            adapter = windowsWireGuardAdapterDiagnosticCode(result.adapterErrorCode);
            status = &result.status;
        };
        if (response->standby) readResult(*response->standby);
        if (response->promotion) readResult(*response->promotion);
        if (response->standbyHealth) {
            readResult(*response->standbyHealth);
            if (response->standbyHealth->reserveHealth) snapshot = &*response->standbyHealth->reserveHealth;
        }
    }

    const auto code = [](const Domain domain, const auto value) {
        return (static_cast<std::uint64_t>(domain) << 16U) | static_cast<std::uint64_t>(value);
    };
    const bool hardFailure = snapshot && snapshot->hardFailure;
    const bool freshProof = snapshot && snapshot->probeFresh && snapshot->dnsHealthy && snapshot->egressProbeHealthy;
    const auto state = status ? status->state : State::Unavailable;
    auto reason = Reason::Completed;
    std::uint64_t errorCode = 0U;
    if (transport != WindowsNamedPipeClientError::None) {
        reason = Reason::TransportFailure;
        errorCode = code(Domain::Transport, transport);
    } else if (protectionError != protection::ProtectionError::None) {
        reason = Reason::AdmissionFailure;
        errorCode = code(Domain::Protection, protectionError);
    } else if (adapter != 0U) {
        reason = Reason::AdapterFailure;
        errorCode = code(Domain::Adapter, adapter);
    } else if (error != LocalAgentError::None) {
        reason = Reason::AdmissionFailure;
        errorCode = code(Domain::Agent, error);
    } else if (hardFailure) {
        reason = Reason::NativeFailure;
        if (session != LocalAgentSessionError::None) errorCode = code(Domain::Session, session);
    } else if (state == State::Preparing &&
        (session == LocalAgentSessionError::None || session == LocalAgentSessionError::HealthUnavailable)) {
        reason = Reason::Preparing;
    } else if (status && status->detailCode == StandbyProfileSuperseded) {
        reason = Reason::ProfileSuperseded;
    } else if (session != LocalAgentSessionError::None) {
        reason = Reason::SessionFailure;
        errorCode = code(Domain::Session, session);
    } else if (!status) {
        reason = Reason::MissingPayload;
        errorCode = code(Domain::Agent, LocalAgentError::InvalidRequest);
    } else if (state == State::Ready) {
        reason = phase == Phase::Proof ? (freshProof ? Reason::ProofAvailable : Reason::ProofUnavailable) : Reason::Ready;
    } else if (state == State::Empty && (phase == Phase::Health || phase == Phase::Proof)) {
        reason = Reason::Empty;
    }

    const bool authenticated = snapshot && snapshot->nativeAuthenticated;
    const std::uint64_t probeState = snapshot ? (freshProof ? 2U : 1U) : 0U;
    const auto proofKind = static_cast<std::uint64_t>(snapshot ? snapshot->proofKind : EgressProofKind::None);
    if (phase == Phase::Health || phase == Phase::Proof) {
        const WindowsStandbyHealthLog::Observation observation{.fields = {
            candidate, protocol, static_cast<std::uint64_t>(state), static_cast<std::uint64_t>(reason),
            errorCode, static_cast<std::uint64_t>(transport), static_cast<std::uint64_t>(error),
            static_cast<std::uint64_t>(session), adapter, static_cast<std::uint64_t>(protectionError),
            authenticated, probeState, hardFailure,
            status && status->reserve ? status->reserve->generation : 0U,
            status && status->reserve ? status->reserve->selection.manifestVersion : 0U,
            snapshot ? snapshot->lastProofError : 0U,
            proofKind,
        }, .loggedAt = diagnostics::SpanClock::now()};
        auto& previous = healthLog.last[phase == Phase::Health ? 0U : 1U];
        if (previous && previous->fields == observation.fields &&
            observation.loggedAt - previous->loggedAt < std::chrono::seconds(60)) return;
        previous = observation;
    } else {
        healthLog.last = {};
    }
    diagnostics::record(diagnostics::Event::StandbyTransition, {
        {Field::StandbyPhase, static_cast<std::uint64_t>(phase)},
        {Field::CandidateFingerprint, candidate},
        {Field::Protocol, protocol},
        {Field::StandbyState, static_cast<std::uint64_t>(state)},
        {Field::StandbyReason, static_cast<std::uint64_t>(reason)},
        {Field::StandbyErrorCode, errorCode},
        {Field::TransportError, static_cast<std::uint64_t>(transport)},
        {Field::AgentError, static_cast<std::uint64_t>(error)},
        {Field::SessionError, static_cast<std::uint64_t>(session)},
        {Field::AdapterError, adapter},
        {Field::ProtectionError, static_cast<std::uint64_t>(protectionError)},
        {Field::RequestCorrelation, trace.correlation},
        {Field::RequestCorrelationHigh, trace.correlationHigh},
        {Field::NativeAuthenticated, authenticated},
        {Field::ProbeState, probeState},
        {Field::ProbeAgeMilliseconds, snapshot && snapshot->probeAgeMilliseconds
            ? *snapshot->probeAgeMilliseconds : UINT32_MAX},
        {Field::LastProofError, snapshot ? snapshot->lastProofError : 0U},
        {Field::ProofKind, proofKind},
        {Field::HardFailure, hardFailure},
    });
}

void recordCommandResult(const LocalAgentCommand command,
    const LocalAgentWireResponse& response) noexcept
{
    if (!diagnosticMutation(command) && !failedHealthRead(command, response)) return;
    const bool lan = isLanCommand(command);
    const auto* health = healthReadResult(command, response);
    diagnostics::record(command == LocalAgentCommand::ReleaseProtection
            ? diagnostics::Event::ProtectionRelease : diagnostics::Event::AgentCommandResult, {
        {diagnostics::Field::Command, static_cast<std::uint64_t>(command)},
        // Operation 0 is the execution result, 1 is durable acknowledgement,
        // and 2 is receipt delivery. None of these imply the next completed.
        {diagnostics::Field::Operation, 0U},
        // LAN execution errors use the stable local category plus broad agent
        // error. Primary event fields retain their established meaning.
        {diagnostics::Field::Error, lan
            ? (response.openVpnLanStatus ? openVpnLanDiagnosticErrorCode(response.openVpnLanStatus->errorCode)
                : UnknownOpenVpnLanDiagnosticError)
            : static_cast<std::uint64_t>(effectiveResponseError(response))},
        {diagnostics::Field::AgentError, lan
            ? static_cast<std::uint64_t>(response.openVpnLanStatus ? response.openVpnLanStatus->error : response.error)
            : (response.session ? static_cast<std::uint64_t>(response.session->sessionError)
                : response.promotion ? static_cast<std::uint64_t>(response.promotion->sessionError)
                : response.standby ? static_cast<std::uint64_t>(response.standby->sessionError)
                : health ? static_cast<std::uint64_t>(health->sessionError)
                : response.protection ? static_cast<std::uint64_t>(protectionSessionError(response.protection->error)) : 0U)},
        {diagnostics::Field::AdapterError, !lan
            ? response.session ? windowsWireGuardAdapterDiagnosticCode(response.session->adapterErrorCode)
                : response.promotion ? windowsWireGuardAdapterDiagnosticCode(response.promotion->adapterErrorCode)
                : response.standby ? windowsWireGuardAdapterDiagnosticCode(response.standby->adapterErrorCode)
                : health ? windowsWireGuardAdapterDiagnosticCode(health->adapterErrorCode) : 0U
            : 0U},
        {diagnostics::Field::ProtectionError, response.protection
            ? static_cast<std::uint64_t>(response.protection->error) : 0U},
        {diagnostics::Field::Success, effectiveResponseError(response) == LocalAgentError::None &&
            (!response.session || response.session->succeeded()) &&
            (!response.promotion || response.promotion->succeeded()) &&
            (!response.standby || response.standby->succeeded()) &&
            (!health || health->snapshot.has_value()) &&
            (!response.openVpnLanStatus || response.openVpnLanStatus->error == LocalAgentError::None)},
    });
}

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.handle_)
    {
        other.handle_ = nullptr;
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    ~UniqueHandle()
    {
        reset();
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return handle_ != nullptr &&
            handle_ != INVALID_HANDLE_VALUE;
    }

private:
    void reset() noexcept
    {
        if (*this) {
            CloseHandle(handle_);
        }
        handle_ = nullptr;
    }

    HANDLE handle_;
};

struct LocalFreeDeleter {
    void operator()(void* value) const noexcept
    {
        if (value != nullptr) {
            LocalFree(value);
        }
    }
};

using LocalPointer =
    std::unique_ptr<void, LocalFreeDeleter>;

enum class IoResult {
    Success,
    TimedOut,
    Failure,
    PeerClosed,
};

[[nodiscard]] IoResult pipeIoFailure(const DWORD error) noexcept
{
    return error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA || error == ERROR_PIPE_NOT_CONNECTED
        ? IoResult::PeerClosed : IoResult::Failure;
}

struct PendingOperation final {
    explicit PendingOperation(const std::size_t bufferBytes)
        : event(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
          buffer(bufferBytes)
    {
        operation.hEvent = event.get();
    }

    ~PendingOperation() { profile::secureWipe(buffer); }

    [[nodiscard]] bool valid() const noexcept
    {
        return static_cast<bool>(event);
    }

    OVERLAPPED operation{};
    UniqueHandle event;
    UniqueHandle retainedPipe;
    std::vector<std::uint8_t> buffer;
};

// Active and deferred ordinary I/O share the same fixed admission budget.
// Repeated kernel cancellation failures must not allocate another event/buffer
// indefinitely. Diagnostics retain their existing separate single-slot guard.
using PipeIoRetention = detail::WindowsPipeIoRetention<PendingOperation, MaximumRetainedPipeIo>;
PipeIoRetention RetainedPipeIo;

[[nodiscard]] std::chrono::steady_clock::time_point deadlineAfter(
    const std::chrono::milliseconds timeout)
{
    return std::chrono::steady_clock::now() + timeout;
}

[[nodiscard]] DWORD remainingMilliseconds(
    const std::chrono::steady_clock::time_point deadline)
{
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0U;
    }
    const auto remaining =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - now);
    const auto count =
        (std::max<std::int64_t>)(1, remaining.count());
    return static_cast<DWORD>((std::min<std::int64_t>)(
        count,
        static_cast<std::int64_t>(
            (std::numeric_limits<DWORD>::max)() - 1U)));
}

// Fixed process-lifetime slot: never free a context still referenced by I/O.
std::atomic_flag DiagnosticCallActive = ATOMIC_FLAG_INIT;
PendingOperation* DiagnosticRetained = nullptr;
thread_local bool DiagnosticIo = false;
bool diagnosticTerminal(PendingOperation& pending, DWORD& bytes) noexcept
{
    if (WaitForSingleObject(pending.event.get(), 0U) != WAIT_OBJECT_0) return false;
    if (GetOverlappedResult(pending.retainedPipe.get(), &pending.operation, &bytes, FALSE)) return true;
    const auto error = GetLastError();
    return error == ERROR_OPERATION_ABORTED || error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA || error == ERROR_PIPE_NOT_CONNECTED;
}
struct DiagnosticCallReservation {
    bool admitted{false}; bool held{false};
    explicit DiagnosticCallReservation(bool diagnostic) {
        if (!diagnostic) { admitted = true; return; }
        if (DiagnosticCallActive.test_and_set(std::memory_order_acquire)) return;
        held = true;
        DWORD ignored = 0U;
        if (DiagnosticRetained && diagnosticTerminal(*DiagnosticRetained, ignored)) { delete DiagnosticRetained; DiagnosticRetained = nullptr; }
        if (DiagnosticRetained) return;
        admitted = true; DiagnosticIo = true;
    }
    ~DiagnosticCallReservation() { if (held) { DiagnosticIo = false; DiagnosticCallActive.clear(std::memory_order_release); } }
};

// Set only while a server lane serves an accepted client.
thread_local const std::function<bool()>* ServerStopping = nullptr;
struct ServerStopScope {
    explicit ServerStopScope(const std::function<bool()>& stopping) noexcept
    { ServerStopping = stopping ? &stopping : nullptr; }
    ~ServerStopScope() { ServerStopping = nullptr; }
    ServerStopScope(const ServerStopScope&) = delete;
    ServerStopScope& operator=(const ServerStopScope&) = delete;
};

[[nodiscard]] DWORD waitForPipeIo(const HANDLE event, std::chrono::steady_clock::time_point deadline)
{
    if (!ServerStopping) return WaitForSingleObject(event, remainingMilliseconds(deadline));
    constexpr DWORD StopPollMilliseconds = 200U;
    constexpr auto StopGrace = std::chrono::seconds{1};
    bool stopping = false;
    for (;;) {
        if (!stopping && (*ServerStopping)()) {
            stopping = true;
            deadline = (std::min)(deadline, std::chrono::steady_clock::now() + StopGrace);
        }
        const DWORD remaining = remainingMilliseconds(deadline);
        const DWORD waited = WaitForSingleObject(event, stopping ? remaining : (std::min)(remaining, StopPollMilliseconds));
        if (waited != WAIT_TIMEOUT || remainingMilliseconds(deadline) == 0U) return waited;
    }
}

[[nodiscard]] IoResult finishOverlapped(
    const HANDLE pipe,
    std::unique_ptr<PendingOperation>& pending,
    PipeIoRetention::Lease& retention,
    const std::chrono::steady_clock::time_point deadline,
    DWORD& transferred)
{
    if (DiagnosticIo) {
        while (std::chrono::steady_clock::now() < deadline) {
            const auto waited = WaitForSingleObject(pending->event.get(), (std::min<DWORD>)(5U, remainingMilliseconds(deadline)));
            if (waited == WAIT_OBJECT_0) {
                if (GetOverlappedResult(pipe, &pending->operation, &transferred, FALSE)) return IoResult::Success;
                const auto error = GetLastError();
                if (error == ERROR_OPERATION_ABORTED || error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA || error == ERROR_PIPE_NOT_CONNECTED) return pipeIoFailure(error);
                break;
            }
            if (waited == WAIT_FAILED) break;
        }
        CancelIoEx(pipe, &pending->operation);
        DWORD ignored = 0U;
        if (!diagnosticTerminal(*pending, ignored)) DiagnosticRetained = pending.release();
        return IoResult::TimedOut;
    }
    const DWORD wait = waitForPipeIo(pending->event.get(), deadline);
    if (wait != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &pending->operation);
        // Cancellation is part of the same deadline. Keep the pre-reserved
        // kernel storage alive instead of granting another one-second wait.
        const DWORD cancelled = WaitForSingleObject(
            pending->event.get(), 0U);
        if (cancelled == WAIT_OBJECT_0) {
            DWORD ignored = 0U;
            static_cast<void>(GetOverlappedResult(
                pipe,
                &pending->operation,
                &ignored,
                FALSE));
        } else {
            // The kernel may still reference the OVERLAPPED, event, and
            // transfer buffer. Keep the duplicated pipe and operation in its
            // pre-reserved slot; later calls reap it only after a terminal
            // signal. A full quarantine refuses new I/O before allocation.
            retention.retain(pending);
        }
        return wait == WAIT_TIMEOUT
            ? IoResult::TimedOut
            : IoResult::Failure;
    }
    if (!GetOverlappedResult(
            pipe,
            &pending->operation,
            &transferred,
            FALSE)) {
        return pipeIoFailure(GetLastError());
    }
    return IoResult::Success;
}

[[nodiscard]] IoResult transferExact(
    const HANDLE pipe,
    const std::span<std::uint8_t> bytes,
    const bool write,
    const std::chrono::steady_clock::time_point deadline)
{
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        auto retention = RetainedPipeIo.acquire([](PendingOperation& pending) {
            DWORD ignored = 0U;
            return diagnosticTerminal(pending, ignored);
        });
        if (!retention) return IoResult::Failure;
        const DWORD remaining = static_cast<DWORD>(
            (std::min<std::size_t>)(
                bytes.size() - offset,
                PipeBufferBytes));
        auto pending =
            std::make_unique<PendingOperation>(remaining);
        if (!pending->valid()) {
            return IoResult::Failure;
        }
        if (std::chrono::steady_clock::now() >= deadline) return IoResult::TimedOut;
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), pipe, GetCurrentProcess(), &duplicate, 0U, FALSE, DUPLICATE_SAME_ACCESS)) return IoResult::Failure;
        pending->retainedPipe = UniqueHandle(duplicate);
        if (write) {
            std::ranges::copy_n(
                bytes.begin() +
                    static_cast<std::ptrdiff_t>(offset),
                remaining,
                pending->buffer.begin());
        }
        DWORD transferred = 0;
        const BOOL completed = write
            ? WriteFile(
                  pipe,
                  pending->buffer.data(),
                  remaining,
                  &transferred,
                  &pending->operation)
            : ReadFile(
                  pipe,
                  pending->buffer.data(),
                  remaining,
                  &transferred,
                  &pending->operation);
        if (!completed) {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING) {
                return pipeIoFailure(GetLastError());
            }
            const IoResult result = finishOverlapped(
                pipe, pending, retention, deadline, transferred);
            if (result != IoResult::Success) {
                return result;
            }
        }
        if (transferred == 0U || transferred > remaining) {
            return transferred == 0U && !write ? IoResult::PeerClosed : IoResult::Failure;
        }
        if (!write) {
            std::ranges::copy_n(
                pending->buffer.begin(),
                transferred,
                bytes.begin() +
                    static_cast<std::ptrdiff_t>(offset));
        }
        offset += transferred;
    }
    return IoResult::Success;
}

[[nodiscard]] IoResult writeFrame(
    const HANDLE pipe,
    const LocalAgentWireBytes& frame,
    const std::chrono::steady_clock::time_point deadline)
{
    if (frame.empty() ||
        frame.size() > MaximumAgentRequestBytes ||
        frame.size() >
            (std::numeric_limits<std::uint32_t>::max)()) {
        return IoResult::Failure;
    }
    const auto length =
        static_cast<std::uint32_t>(frame.size());
    std::array<std::uint8_t, 4> header{
        static_cast<std::uint8_t>(length >> 24U),
        static_cast<std::uint8_t>(length >> 16U),
        static_cast<std::uint8_t>(length >> 8U),
        static_cast<std::uint8_t>(length),
    };
    const IoResult headerResult = transferExact(
        pipe, header, true, deadline);
    if (headerResult != IoResult::Success) {
        return headerResult;
    }
    return transferExact(
        pipe,
        std::span<std::uint8_t>(
            const_cast<std::uint8_t*>(frame.data()),
            frame.size()),
        true,
        deadline);
}

[[nodiscard]] IoResult readFrame(
    const HANDLE pipe,
    LocalAgentWireBytes& frame,
    const std::chrono::steady_clock::time_point deadline)
{
    std::array<std::uint8_t, 4> header{};
    const IoResult headerResult =
        transferExact(pipe, header, false, deadline);
    if (headerResult != IoResult::Success) {
        return headerResult;
    }
    const std::uint32_t length =
        (static_cast<std::uint32_t>(header[0]) << 24U) |
        (static_cast<std::uint32_t>(header[1]) << 16U) |
        (static_cast<std::uint32_t>(header[2]) << 8U) |
        static_cast<std::uint32_t>(header[3]);
    if (length == 0U ||
        length > MaximumAgentRequestBytes) {
        return IoResult::Failure;
    }
    frame.assign(length, 0U);
    return transferExact(pipe, frame, false, deadline);
}

void clearWireBytes(LocalAgentWireBytes& bytes) noexcept
{
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
    }
}

[[nodiscard]] std::optional<LocalAgentNonce> randomNonce()
{
    LocalAgentNonce nonce{};
    if (RAND_bytes(
            nonce.data(),
            static_cast<int>(nonce.size())) != 1) {
        return std::nullopt;
    }
    return nonce;
}

[[nodiscard]] bool nonceEquals(
    const LocalAgentNonce& left,
    const LocalAgentNonce& right) noexcept
{
    return CRYPTO_memcmp(
               left.data(), right.data(), left.size()) == 0;
}

[[nodiscard]] bool performClientHandshake(
    const HANDLE pipe,
    const std::chrono::steady_clock::time_point deadline)
{
    const auto clientNonce = randomNonce();
    if (!clientNonce.has_value()) {
        return false;
    }
    auto hello = encodeClientHello(*clientNonce);
    const IoResult writeResult =
        writeFrame(pipe, hello, deadline);
    clearWireBytes(hello);
    if (writeResult != IoResult::Success) {
        return false;
    }

    LocalAgentWireBytes serverFrame;
    if (readFrame(pipe, serverFrame, deadline) !=
        IoResult::Success) {
        return false;
    }
    const auto serverHello = decodeServerHello(serverFrame);
    clearWireBytes(serverFrame);
    if (!serverHello.decoded() ||
        !nonceEquals(
            serverHello.value->echoedClientNonce,
            *clientNonce)) {
        return false;
    }

    auto finish =
        encodeClientFinish(serverHello.value->serverNonce);
    const IoResult finishResult =
        writeFrame(pipe, finish, deadline);
    clearWireBytes(finish);
    return finishResult == IoResult::Success;
}

[[nodiscard]] bool performServerHandshake(
    const HANDLE pipe,
    const std::chrono::steady_clock::time_point deadline)
{
    LocalAgentWireBytes clientFrame;
    if (readFrame(pipe, clientFrame, deadline) !=
        IoResult::Success) {
        return false;
    }
    const auto clientHello = decodeClientHello(clientFrame);
    clearWireBytes(clientFrame);
    const auto serverNonce = randomNonce();
    if (!clientHello.decoded() || !serverNonce.has_value()) {
        return false;
    }

    auto hello = encodeServerHello(
        *clientHello.value, *serverNonce);
    const IoResult writeResult =
        writeFrame(pipe, hello, deadline);
    clearWireBytes(hello);
    if (writeResult != IoResult::Success) {
        return false;
    }

    LocalAgentWireBytes finishFrame;
    if (readFrame(pipe, finishFrame, deadline) !=
        IoResult::Success) {
        return false;
    }
    const auto finish = decodeClientFinish(finishFrame);
    clearWireBytes(finishFrame);
    return finish.decoded() &&
        nonceEquals(*finish.value, *serverNonce);
}

[[nodiscard]] std::optional<UniqueHandle> openClientPipe(
    const WindowsNamedPipeClientConfiguration& configuration,
    const std::optional<std::chrono::steady_clock::time_point> absoluteDeadline = std::nullopt,
    DWORD* refusalError = nullptr,
    const bool refuseMissingEndpoint = false)
{
    if(refusalError)*refusalError=ERROR_SUCCESS;
    const auto deadline = absoluteDeadline.value_or(deadlineAfter(configuration.connectTimeout));
    const auto missingEndpointDeadline = (std::min)(deadline,
        boundedLocalAgentDeadline(std::chrono::steady_clock::now(), std::chrono::milliseconds(100)));
    while (std::chrono::steady_clock::now() < deadline) {
        HANDLE rawPipe = CreateFileW(
            configuration.pipeName.c_str(),
            PipeClientAccess,
            0U,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
                SECURITY_IDENTIFICATION,
            nullptr);
        if (rawPipe != INVALID_HANDLE_VALUE) {
            return UniqueHandle(rawPipe);
        }
        const DWORD error = GetLastError();
        if(refusalError)*refusalError=error;
        if (refuseMissingEndpoint && error == ERROR_FILE_NOT_FOUND &&
            std::chrono::steady_clock::now() >= missingEndpointDeadline) return std::nullopt;
        if (error != ERROR_FILE_NOT_FOUND &&
            error != ERROR_PIPE_BUSY) {
            return std::nullopt;
        }
        const DWORD wait = (std::min<DWORD>)(
            remainingMilliseconds(deadline), 50U);
        if (wait == 0U) {
            break;
        }
        WaitNamedPipeW(configuration.pipeName.c_str(), wait);
        const auto remaining = remainingMilliseconds(deadline);
        if (remaining == 0U) break;
        std::this_thread::sleep_for(std::chrono::milliseconds((std::min<DWORD>)(10U, remaining)));
    }
    return std::nullopt;
}

[[nodiscard]] bool verifyPipeServer(
    const HANDLE pipe,
    const WindowsNamedPipeClientConfiguration& configuration,
    const std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt)
{
    ULONG processId = 0;
    if (deadline) return std::chrono::steady_clock::now() < *deadline &&
        GetNamedPipeServerProcessId(pipe, &processId) && processIdentityMatchesBeforeDeadline(
            processId, configuration.expectedServerSid, configuration.expectedServerImageSha256, *deadline);
    return GetNamedPipeServerProcessId(pipe, &processId) &&
        processIdentityMatches(
            processId,
            configuration.expectedServerSid,
            configuration.expectedServerImageSha256);
}

[[nodiscard]] bool processStillRunning(const std::uint64_t processId)
{
    const UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(processId)));
    if (!process) return GetLastError() == ERROR_ACCESS_DENIED;
    DWORD exitCode = 0U;
    return GetExitCodeProcess(process.get(), &exitCode) && exitCode == STILL_ACTIVE;
}

[[nodiscard]] bool installedAgentPipeStartupRefused(const WindowsNamedPipeClientConfiguration& configuration)
{
    if (!detail::isInstalledWindowsAgentPipe(configuration.pipeName, configuration.expectedServerSid)) return false;
    struct ServiceHandle {
        SC_HANDLE handle;
        ~ServiceHandle() { if (handle) CloseServiceHandle(handle); }
    } manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!manager.handle) return false;
    const ServiceHandle service{OpenServiceW(manager.handle, L"DevourVpnAgent", SERVICE_QUERY_STATUS)};
    SERVICE_STATUS status{};
    return service.handle && QueryServiceStatus(service.handle, &status) &&
        detail::windowsAgentPipeBindFailed(status.dwCurrentState, status.dwWin32ExitCode, status.dwServiceSpecificExitCode);
}

[[nodiscard]] bool verifyPipeClient(
    const HANDLE pipe,
    const WindowsNamedPipeServerConfiguration& configuration)
{
    ULONG processId = 0;
    return GetNamedPipeClientProcessId(pipe, &processId) &&
        captureAuthenticatedDiagnosticActor(
            processId,
            configuration.allowedClientSid,
            configuration.allowedClientImageSha256,
            configuration.diagnosticAuthorizationEpoch).has_value();
}

[[nodiscard]] std::optional<AuthenticatedDiagnosticActor> capturePipeClientActor(
    const HANDLE pipe, const WindowsNamedPipeServerConfiguration& configuration,
    std::optional<WindowsAgentCallerCapture>& callerTrust)
{
    ULONG processId = 0U;
    if (!GetNamedPipeClientProcessId(pipe, &processId)) return std::nullopt;
    if (configuration.runtimeTrust) {
        if (configuration.userScopes) {
            const auto policy = configuration.userScopes->policy();
            if (!policy) return std::nullopt;
            for (const auto& sid : policy->allowedSids) {
                auto captured = configuration.runtimeTrust->captureCaller(processId, std::wstring(sid.begin(), sid.end()), policy->epoch);
                if (captured && configuration.userScopes->current(captured->actor)) {
                    callerTrust = std::move(captured); return callerTrust->actor;
                }
            }
            return std::nullopt;
        }
        callerTrust = configuration.runtimeTrust->captureCaller(processId, configuration.allowedClientSid, configuration.diagnosticAuthorizationEpoch);
        return callerTrust ? std::optional{callerTrust->actor} : std::nullopt;
    }
    if (configuration.userScopes) {
        const auto policy=configuration.userScopes->policy();if(!policy)return std::nullopt;
        for(const auto& sid:policy->allowedSids){
            const auto actor=captureAuthenticatedDiagnosticActor(processId,std::wstring(sid.begin(),sid.end()),
                configuration.allowedClientImageSha256,policy->epoch);
            if(actor && configuration.userScopes->current(*actor))return actor;
        }
        return std::nullopt;
    }
    return captureAuthenticatedDiagnosticActor(processId, configuration.allowedClientSid,
        configuration.allowedClientImageSha256, configuration.diagnosticAuthorizationEpoch);
}

[[nodiscard]] bool isValidSidString(
    const std::wstring& sid)
{
    PSID parsed = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &parsed)) {
        return false;
    }
    const LocalPointer owner(parsed);
    return IsValidSid(parsed) != FALSE;
}

[[nodiscard]] std::optional<std::wstring> listenerSecuritySddl(
    const WindowsNamedPipeServerConfiguration& configuration)
{
    // The production service runs as LocalSystem. Local fixture servers own
    // their private endpoint under the account running the test.
    static const auto serverSid = currentProcessUserSid();
    if (!serverSid) return std::nullopt;
    std::wstring sddl = L"D:P(A;;GA;;;" + *serverSid + L")";
    const auto grantClient = [&](const std::wstring_view sid) {
        // The hex access mask is PipeClientAccess above.
        sddl += L"(A;;0x0012008b;;;";
        sddl += sid;
        sddl += L")";
    };
    if (configuration.userScopes) {
        const auto policy = configuration.userScopes->pipePolicy();
        if (!policy) return std::nullopt;
        for (const auto& sid : policy->allowedSids) grantClient(std::wstring(sid.begin(), sid.end()));
    } else {
        grantClient(configuration.allowedClientSid);
    }
    return sddl;
}

[[nodiscard]] LocalPointer listenerSecurityDescriptor(const std::wstring& sddl)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(),
            SDDL_REVISION_1,
            &descriptor,
            nullptr)) {
        return {};
    }
    return LocalPointer(descriptor);
}

[[nodiscard]] std::optional<UniqueHandle> createServerPipe(
    const std::wstring& pipeName, const bool first, PSECURITY_DESCRIPTOR descriptor,
    std::uint32_t& nativeError)
{
    SECURITY_ATTRIBUTES security{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = descriptor,
        .bInheritHandle = FALSE,
    };
    HANDLE rawPipe = CreateNamedPipeW(
        pipeName.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | WRITE_DAC |
            (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0U),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        MaximumPipeInstances,
        PipeBufferBytes,
        PipeBufferBytes,
        0U,
        descriptor ? &security : nullptr);
    if (rawPipe == INVALID_HANDLE_VALUE) {
        nativeError = GetLastError();
        return std::nullopt;
    }
    nativeError = ERROR_SUCCESS;
    return UniqueHandle(rawPipe);
}

[[nodiscard]] IoResult connectServerPipe(
    const HANDLE pipe,
    const std::chrono::steady_clock::time_point deadline)
{
    auto retention = RetainedPipeIo.acquire([](PendingOperation& pending) {
        DWORD ignored = 0U;
        return diagnosticTerminal(pending, ignored);
    });
    if (!retention) return IoResult::Failure;
    auto pending = std::make_unique<PendingOperation>(0U);
    if (!pending->valid()) {
        return IoResult::Failure;
    }
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), pipe, GetCurrentProcess(), &duplicate,
            0U, FALSE, DUPLICATE_SAME_ACCESS)) return IoResult::Failure;
    pending->retainedPipe = UniqueHandle(duplicate);
    const BOOL connected =
        ConnectNamedPipe(pipe, &pending->operation);
    if (connected) {
        return IoResult::Success;
    }
    const DWORD error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) {
        return IoResult::Success;
    }
    if (error != ERROR_IO_PENDING) {
        return pipeIoFailure(error);
    }
    DWORD ignored = 0;
    return finishOverlapped(
        pipe, pending, retention, deadline, ignored);
}

[[nodiscard]] std::int64_t unixMilliseconds() noexcept
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] bool supportsProtocol(
    const LocalAgentCapabilities& capabilities,
    const std::string& protocol)
{
    return std::ranges::find(
               capabilities.supportedProtocols, protocol) !=
        capabilities.supportedProtocols.end();
}

[[nodiscard]] bool validCapabilities(
    const LocalAgentCapabilities& capabilities)
{
    if (!capabilities.available ||
        capabilities.protocolVersion !=
            LocalAgentProtocolVersion ||
        capabilities.maximumRequestBytes == 0U ||
        capabilities.maximumRequestBytes >
            MaximumAgentRequestBytes ||
        !isValidLocalAgentUnavailableProtocols(capabilities) ||
        capabilities.supportedProtocols.size() >
            MaximumAgentCandidates ||
        (capabilities.sessionCommandsAvailable &&
            capabilities.supportedProtocols.empty()) ||
        (capabilities.healthCommandAvailable &&
            !capabilities.sessionCommandsAvailable)) {
        return false;
    }
    std::unordered_set<std::string> unique;
    for (const std::string& protocol :
         capabilities.supportedProtocols) {
        if (protocol.size() < 2U || protocol.size() > 64U ||
            !((protocol.front() >= 'a' &&
                  protocol.front() <= 'z') ||
                (protocol.front() >= '0' &&
                    protocol.front() <= '9')) ||
            !std::ranges::all_of(
                protocol,
                [](const char character) {
                    return (character >= 'a' &&
                               character <= 'z') ||
                        (character >= '0' &&
                            character <= '9') ||
                        character == '_' || character == '-';
                }) ||
            !unique.insert(protocol).second ||
            !isSupportedProtocolConfiguration(protocol)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] LocalAgentSessionResult sessionResult(
    const WindowsWireGuardSessionStatus& status)
{
    return {
        .sessionError = status.result.error,
        .adapterErrorCode =
            status.result.adapterError ==
                WindowsWireGuardAdapterError::None
            ? std::string{}
            : std::string(
                  windowsWireGuardAdapterErrorCode(
                      status.result.adapterError)),
        .state = status.state,
        .selection = status.selection,
    };
}

void setSessionOperationResponse(
    LocalAgentWireResponse& response,
    WindowsWireGuardSession& session,
    const WindowsWireGuardSessionResult& operation)
{
    auto result = sessionResult(session.status());
    if (result.state == LocalAgentConnectionState::Connected &&
        operation.error != WindowsWireGuardSessionError::None) {
        // A rejected mutation may leave an existing session healthy. Its
        // operation error is not an error in that Connected snapshot; the
        // wire deliberately rejects Connected snapshots carrying an error.
        response.error = LocalAgentError::Rejected;
        return;
    }
    result.sessionError = operation.error;
    result.adapterErrorCode =
        operation.adapterError ==
            WindowsWireGuardAdapterError::None
        ? std::string{}
        : std::string(
              windowsWireGuardAdapterErrorCode(
                  operation.adapterError));
    response.session = std::move(result);
}

} // namespace

WindowsNamedPipeConnectCancellation::WindowsNamedPipeConnectCancellation(
    std::function<void()> reset, std::function<void()> cancel,
    std::function<std::chrono::steady_clock::time_point()> now)
    : reset_(std::move(reset)), cancel_(std::move(cancel)), now_(std::move(now))
{
    if (!reset_ || !cancel_ || !now_) throw std::invalid_argument("missing connect cancellation signal");
}

bool WindowsNamedPipeConnectCancellation::begin(
    const AuthenticatedDiagnosticActor& actor, const std::string_view connectKey)
{
    constexpr std::string_view Prefix = "connect-session:";
    if (!actor.alive() || !actor.hasProtectionScope() || !connectKey.starts_with(Prefix) ||
        !isCanonicalRequestId(std::string(connectKey.substr(Prefix.size())))) return false;
    std::lock_guard lock(mutex_);
    if (!connectKey_.empty()) return false;
    reset_(); // Reset before publication: a concurrent Stop cannot be lost.
    actor_ = actor;
    connectKey_ = connectKey;
    cancelled_ = !pendingKey_.empty() && now_() < pendingUntil_ && pendingKey_ == connectKey &&
        pendingActor_.principalKey() == actor.principalKey() &&
        pendingActor_.authorizationEpoch() == actor.authorizationEpoch();
    pendingKey_.clear(); pendingActor_ = {};
    // A Stop may overtake primary-pipe admission. Apply its bounded exact-key
    // latch after reset and before any native Connect work can begin.
    if (cancelled_) cancel_();
    return true;
}

void WindowsNamedPipeConnectCancellation::finish(const std::string_view connectKey) noexcept
{
    std::lock_guard lock(mutex_);
    if (connectKey_ != connectKey) return;
    completedKey_ = connectKey_;
    connectKey_.clear();
    actor_ = {};
    cancelled_ = false;
}

LocalAgentError WindowsNamedPipeConnectCancellation::cancel(
    const AuthenticatedDiagnosticActor& actor, const std::string_view connectKey) noexcept
{
    try {
        std::lock_guard lock(mutex_);
        constexpr std::string_view Prefix = "connect-session:";
        if (!actor.alive() || !actor.hasProtectionScope()) return LocalAgentError::AuthenticationRequired;
        if (!connectKey.starts_with(Prefix) || !isCanonicalRequestId(std::string(connectKey.substr(Prefix.size()))))
            return LocalAgentError::Rejected;
        if (connectKey_.empty()) {
            if (connectKey == completedKey_) return LocalAgentError::Rejected;
            if (!pendingKey_.empty() && now_() < pendingUntil_ &&
                (pendingKey_ != connectKey || pendingActor_.principalKey() != actor.principalKey() ||
                    pendingActor_.authorizationEpoch() != actor.authorizationEpoch())) return LocalAgentError::Rejected;
            pendingActor_ = actor; pendingKey_ = connectKey;
            pendingUntil_ = now_() + std::chrono::seconds(15);
            return LocalAgentError::None;
        }
        if (
            actor.principalKey() != actor_.principalKey() ||
            actor.authorizationEpoch() != actor_.authorizationEpoch())
            return LocalAgentError::AuthenticationRequired;
        if (connectKey_.empty() || connectKey_ != connectKey) return LocalAgentError::Rejected;
        if (!cancelled_) {
            // Holding this short signal fence prevents a late cancellation of
            // the next attempt after the primary finishes the targeted one.
            cancel_();
            cancelled_ = true;
        }
        return LocalAgentError::None;
    } catch (...) { return LocalAgentError::Unavailable; }
}

WindowsNamedPipeAgentClient::WindowsNamedPipeAgentClient(
    WindowsNamedPipeClientConfiguration configuration)
    : configuration_(std::move(configuration))
{
    if (!isValidLocalPipeName(configuration_.pipeName) ||
        !isValidSidString(configuration_.expectedServerSid) ||
        !isCanonicalSha256(
            configuration_.expectedServerImageSha256) ||
        configuration_.connectTimeout <=
            std::chrono::milliseconds::zero() ||
        configuration_.requestTimeout <=
            std::chrono::milliseconds::zero() ||
        configuration_.nativeConnectTimeout <= std::chrono::milliseconds::zero() ||
        configuration_.nativeConnectTimeout > LocalAgentNativeConnectBudget ||
        configuration_.nativeCleanupTimeout <= std::chrono::milliseconds::zero() ||
        configuration_.nativeCleanupTimeout > LocalAgentNativeCleanupBudget) {
        throw std::invalid_argument(
            "invalid named-pipe client configuration");
    }
    ordinaryQueue_ = ordinaryRequestQueue(configuration_.pipeName);
}

std::uint64_t WindowsNamedPipeAgentClient::serviceProcess() const
{
    return ordinaryQueue_->endpoint();
}

LocalAgentCapabilities
WindowsNamedPipeAgentClient::capabilities()
{
    try {
        auto context = requestContext({});
        LocalAgentError admissionError=LocalAgentError::Unavailable;
        auto response = call(
            encodeCapabilitiesRequest(context), context,std::nullopt,false,false,&admissionError);
        if (!response) return {.admissionError=admissionError};
        if (response->error != LocalAgentError::None) return {.admissionError=response->error};
        if (!response->capabilities) return {.admissionError=LocalAgentError::InvalidRequest};
        auto result=std::move(*response->capabilities);
        result.admissionError=result.available?LocalAgentError::None:LocalAgentError::Unavailable;
        if (result.available) {
            result.egressProofAvailable = supportsEgressProof();
            if (configuration_.enableInverseSplitTunnel)
                result.inverseSplitTunnelAvailable = supportsInverseSplitTunnel(false);
            if (configuration_.enableApplicationSplitTunnel)
                result.applicationSplitTunnelAvailable = supportsApplicationSplitTunnel(false, &result);
            if (configuration_.enableLiveApplicationPolicyNegotiation && result.applicationSplitTunnelAvailable &&
                !liveApplicationPolicyExtensionUnavailable_.load()) {
                const auto query = requestContext({}, LocalAgentCommand::LiveApplicationPolicyCapabilities);
                LocalAgentError cause = LocalAgentError::Unavailable;
                const auto live = call(encodeLiveApplicationPolicyCapabilitiesRequest(query), query,
                    std::nullopt, false, false, &cause);
                if (live && live->error == LocalAgentError::None)
                    result.liveApplicationPolicyAvailable = live->liveApplicationPolicyCapabilities.value_or(false);
                else if ((live ? live->error : cause) == LocalAgentError::CapabilityUnavailable)
                    liveApplicationPolicyExtensionUnavailable_.store(true);
            }
            if (configuration_.enableLiveRoutingRulesNegotiation) {
                const auto liveContext = requestContext({}, LocalAgentCommand::LiveRoutingRulesCapabilities);
                LocalAgentError cause = LocalAgentError::Unavailable;
                const auto live = call(encodeLiveRoutingRulesCapabilitiesRequest(liveContext), liveContext,
                    std::nullopt, false, false, &cause);
                if (live && live->error == LocalAgentError::None && live->liveRoutingRulesCapabilities) {
                    result.liveRoutingRulesAvailable = *live->liveRoutingRulesCapabilities;
                    if (result.liveRoutingRulesAvailable) liveRoutingRulesObserved_.store(true);
                } else {
                    if (live) cause = live->error;
                    if (liveRoutingRulesObserved_.load()) {
                        result.liveRoutingRulesAdmissionError = cause == LocalAgentError::None ||
                            cause == LocalAgentError::CapabilityUnavailable ? LocalAgentError::Unavailable : cause;
                    } else if (cause != LocalAgentError::CapabilityUnavailable) {
                        result.liveRoutingRulesAdmissionError = cause;
                    }
                }
            }
        }
        return result;
    } catch (...) {
        return {.admissionError=LocalAgentError::Unavailable};
    }
}

bool WindowsNamedPipeAgentClient::supportsEgressProof()
{
    if (!configuration_.enableEgressProof) return false;
    if (const int known = egressProofSupport_.load(); known >= 0) return known == 1;
    const auto context = requestContext({}, LocalAgentCommand::EgressProofCapabilities);
    const auto response = call(encodeEgressProofRequest(context, LocalAgentCommand::EgressProofCapabilities), context);
    // Transport loss during any part of the authenticated exchange leaves
    // support unknown. The next ordinary request can negotiate again.
    if (!response) return false;
    if (response->error == LocalAgentError::None && response->egressProofCapabilities) {
        egressProofSupport_.store(*response->egressProofCapabilities ? 1 : 0);
        return *response->egressProofCapabilities;
    }
    if (response->error == LocalAgentError::InvalidRequest || response->error == LocalAgentError::CapabilityUnavailable)
        egressProofSupport_.store(0);
    return false;
}

bool WindowsNamedPipeAgentClient::supportsInverseSplitTunnel(const bool requireReady)
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::SplitTunnelCapabilities);
        const auto response = call(encodeSplitTunnelCapabilitiesRequest(context), context);
        if (!response || response->error != LocalAgentError::None || !response->inverseSplitTunnelCapabilities) {
            // Old agents close unknown commands. Never fall back to direct or
            // an unguarded tunnel for an inverse policy they cannot enforce.
            return false;
        }
        // A decoded false is temporary enforcement readiness, not missing
        // grammar. Dormant Set and primary Connect must reach the coordinator
        // that owns cleanup and activation; the server enforces readiness.
        return !requireReady || *response->inverseSplitTunnelCapabilities;
    } catch (...) { return false; }
}

bool WindowsNamedPipeAgentClient::supportsApplicationSplitTunnel(const bool requireReady,
    LocalAgentCapabilities* const capabilities)
{
    try {
        const auto query = [this](const bool includeProtocols) {
            const auto context = requestContext({}, LocalAgentCommand::ApplicationSplitTunnelCapabilities);
            return call(encodeApplicationSplitTunnelCapabilitiesRequest(context, includeProtocols), context);
        };
        auto response = query(capabilities != nullptr);
        if (capabilities && (!response || response->error != LocalAgentError::None ||
                !response->applicationSplitTunnelCapabilities)) response = query(false);
        const bool known = response && response->error == LocalAgentError::None &&
            response->applicationSplitTunnelCapabilities.has_value();
        applicationSplitExtensionSupported_.store(known);
        if (known && capabilities)
            capabilities->applicationSplitTunnelProtocols = std::move(response->applicationSplitTunnelProtocols);
        return known && (!requireReady || *response->applicationSplitTunnelCapabilities);
    } catch (...) { applicationSplitExtensionSupported_.store(false); return false; }
}

std::optional<TrafficJournalSnapshot> WindowsNamedPipeAgentClient::trafficJournal(const TrafficJournalQuery& query)
{
    try {
        auto context = requestContext({}, LocalAgentCommand::TrafficJournal);
        // The page renews its opt-in on each read. Changed replies and an
        // explicit opt-out keep detail, without tracing every lease renewal.
        context.keepDiagnosticDetail = query.setEnabled == false;
        const auto response = call(encodeTrafficJournalRequest(context, query), context);
        if (!response || response->error != LocalAgentError::None || !response->trafficJournal) return std::nullopt;
        return response->trafficJournal;
    } catch (...) { return std::nullopt; }
}

LocalAgentError WindowsNamedPipeAgentClient::setDiagnosticsLogging(const bool enabled)
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::SetDiagnosticsLogging);
        LocalAgentError cause = LocalAgentError::Unavailable;
        const auto response = call(encodeSetDiagnosticsLoggingRequest(context, enabled), context,
            std::nullopt, false, false, &cause);
        if (!response) return cause;
        if (response->error != LocalAgentError::None) return response->error;
        return response->diagnosticsLogging == enabled ? LocalAgentError::None : LocalAgentError::InvalidRequest;
    } catch (...) { return LocalAgentError::Unavailable; }
}

LocalAgentError WindowsNamedPipeAgentClient::eraseDiagnosticLog()
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::SetDiagnosticsLogging);
        LocalAgentError cause = LocalAgentError::Unavailable;
        const auto response = call(encodeEraseDiagnosticLogRequest(context), context,
            std::nullopt, false, false, &cause);
        if (!response) return cause;
        if (response->error != LocalAgentError::None) return response->error;
        return response->diagnosticsLogging ? LocalAgentError::None : LocalAgentError::InvalidRequest;
    } catch (...) { return LocalAgentError::Unavailable; }
}

AgentEncryptionIdentityResult
WindowsNamedPipeAgentClient::encryptionIdentity()
{
    try {
        auto context = requestContext({}, LocalAgentCommand::EncryptionIdentity);
        auto response = call(
            encodeEncryptionIdentityRequest(context), context);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None ||
            !response->encryptionIdentity.has_value()) {
            return {.error = response->error};
        }
        return {
            .identity =
                std::move(*response->encryptionIdentity),
            .error = LocalAgentError::None,
        };
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentResult WindowsNamedPipeAgentClient::stageProfile(
    StageProfileRequest request)
{
    try {
        auto context = requestContext(
            stageProfileIdempotencyKey(request), LocalAgentCommand::StageProfile);
        auto response = call(
            encodeStageProfileRequest(context, request), context);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        return {.error = response->error};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentResult WindowsNamedPipeAgentClient::stageLocalKeys(StageProfileRequest request)
{
    if (!isValidLocalKeyStage(request)) return {.error = LocalAgentError::InvalidRequest};
    try {
        const auto context = requestContext(stageProfileIdempotencyKey(request), LocalAgentCommand::StageLocalKeys);
        const auto response = call(encodeStageLocalKeysRequest(context, request), context);
        // An older service closes an unknown extension. It must never receive
        // the local source on its managed StageProfile lane as a fallback.
        return {.error = response ? response->error : LocalAgentError::CapabilityUnavailable};
    } catch (...) { return {.error = LocalAgentError::Unavailable}; }
}

LocalAgentSessionResult
WindowsNamedPipeAgentClient::connectSession(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey)
{
    return connectSession(std::move(selection), std::move(idempotencyKey), SplitTunnelPolicy{});
}

LocalAgentSessionResult WindowsNamedPipeAgentClient::connectSession(
    LocalAgentSessionSelection selection, std::string idempotencyKey, SplitTunnelPolicy policy)
{
    return connectSessionImpl(std::move(selection), std::move(idempotencyKey), std::move(policy), std::nullopt);
}

LocalAgentSessionResult WindowsNamedPipeAgentClient::connectSession(
    LocalAgentSessionSelection selection, std::string idempotencyKey, SplitTunnelPolicy policy,
    const std::optional<protection::Generation> connectAuthority)
{
    // The authority-aware lane must never silently downgrade to a legacy Start
    // when the original Start's status proof is unavailable.
    if (!connectAuthority) return {.error = LocalAgentError::CapabilityUnavailable};
    if (protection::isZeroSessionId(connectAuthority->machineSessionId) || connectAuthority->value == 0U)
        return {.error = LocalAgentError::InvalidRequest};
    return connectSessionImpl(std::move(selection), std::move(idempotencyKey), std::move(policy), connectAuthority);
}

LocalAgentSessionResult WindowsNamedPipeAgentClient::connectSessionImpl(
    LocalAgentSessionSelection selection, std::string idempotencyKey, SplitTunnelPolicy policy,
    const std::optional<protection::Generation> connectAuthority)
{
    if (!isValidSplitTunnelPolicy(policy)) return {.error = LocalAgentError::InvalidRequest};
    {
        const auto deadline = diagnostics::currentRequestPurpose == diagnostics::RecoveryRequestPurpose
            ? diagnostics::SpanClock::now() + std::chrono::seconds(2)
            : (diagnostics::SpanClock::time_point::max)();
        const diagnostics::RequestDeadlineScope preflight(deadline);
        if (policy.applicationsMode != SplitTunnelMode::Off && !supportsApplicationSplitTunnel(false))
            return {.error = LocalAgentError::CapabilityUnavailable};
        if ((policy.mode == SplitTunnelMode::Include || !policy.domains.empty()) && !supportsInverseSplitTunnel(false))
            return {.error = LocalAgentError::CapabilityUnavailable};
    }
    if (policy.applicationsMode != SplitTunnelMode::Off) applicationPolicyMayBeRetained_.store(true);
    {
        std::lock_guard lock(connectCancellationMutex_);
        activeConnectKey_ = idempotencyKey;
        activeConnectCancellationRequested_ = false;
    }
    const auto retire = std::shared_ptr<void>(nullptr, [this, key = idempotencyKey](void*) {
        std::lock_guard lock(connectCancellationMutex_);
        if (activeConnectKey_ == key) activeConnectKey_.clear();
    });
    try {
        auto context =
            requestContext(std::move(idempotencyKey), LocalAgentCommand::ConnectSession);
        auto response = call(
            encodeConnectSessionRequest(
                context, selection, policy, connectAuthority), context);
        if (response && response->protection &&
            response->protection->error == protection::ProtectionError::StaleGeneration) {
            // Server admission can become stale while another authenticated
            // process completes a lease. Refresh and retry once, retaining the
            // original operation key and any original Start authority. A new
            // status generation is never permission to supersede an owner Stop.
            // Keep the original absolute budget and never retry an ambiguous reply.
            const auto statusLimit = diagnostics::currentRequestPurpose == diagnostics::RecoveryRequestPurpose
                ? diagnostics::SpanClock::now() + std::chrono::seconds(2)
                : (diagnostics::SpanClock::time_point::max)();
            const diagnostics::RequestDeadlineScope statusScope(statusLimit);
            auto statusContext = requestContext({}, LocalAgentCommand::ProtectionStatus);
            statusContext.deadline = (std::min)(statusContext.deadline, context.deadline);
            statusContext.deadlineUnixMilliseconds = (std::min)(
                statusContext.deadlineUnixMilliseconds, context.deadlineUnixMilliseconds);
            const auto status = call(encodeProtectionStatusRequest(statusContext, connectAuthority.has_value()), statusContext);
            if (status && status->error == LocalAgentError::None && status->protection &&
                status->protection->available && status->protection->error == protection::ProtectionError::None) {
                auto retryContext = context;
                retryContext.requestId = requestIds_.nextUuid();
                bool retry = false;
                {
                    std::lock_guard lock(connectCancellationMutex_);
                    // A Stop between attempts applies to this entire user
                    // operation, even if the first attempt already finished.
                    if (activeConnectKey_ == context.idempotencyKey && !activeConnectCancellationRequested_) {
                        retry = true;
                    }
                }
                if (retry) response = call(encodeConnectSessionRequest(
                    retryContext, selection, policy, connectAuthority), retryContext);
            }
        }
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        return legacySessionResponse(*response);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentResult WindowsNamedPipeAgentClient::cancelConnect()
{
    try {
        std::string key;
        {
            std::lock_guard lock(connectCancellationMutex_);
            key = activeConnectKey_;
            if (!key.empty()) activeConnectCancellationRequested_ = true;
        }
        if (key.empty()) return {.error = LocalAgentError::Rejected};
        const auto context = requestContext(std::move(key), LocalAgentCommand::CancelConnect);
        const auto response = call(encodeCancelConnectRequest(context), context, std::nullopt, false, true);
        return {.error = response ? response->error : LocalAgentError::Unavailable};
    } catch (...) { return {.error = LocalAgentError::Unavailable}; }
}

LocalAgentSessionResult
WindowsNamedPipeAgentClient::disconnectSession(
    std::string idempotencyKey)
{
    try {
        auto context =
            requestContext(std::move(idempotencyKey), LocalAgentCommand::DisconnectSession);
        auto response = call(
            encodeDisconnectSessionRequest(context), context);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        return legacySessionResponse(*response);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentSessionResult
WindowsNamedPipeAgentClient::releaseProtection(
    std::string idempotencyKey)
{
    try {
        const auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::ReleaseProtection);
        auto response = call(encodeReleaseProtectionRequest(context), context);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        return legacySessionResponse(*response);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentSessionResult
WindowsNamedPipeAgentClient::sessionStatus()
{
    try {
        auto context = requestContext({}, LocalAgentCommand::SessionStatus);
        auto response = call(
            encodeSessionStatusRequest(context), context);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        return legacySessionResponse(*response);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentHealthResult
WindowsNamedPipeAgentClient::sessionHealth()
{
    try {
        auto context = requestContext({}, LocalAgentCommand::SessionHealth);
        auto response = call(
            encodeSessionHealthRequest(context), context);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable, .unanswered = true};
        }
        if (effectiveResponseError(*response) != LocalAgentError::None ||
            !response->health.has_value()) {
            const auto error = effectiveResponseError(*response);
            return {.error = error == LocalAgentError::None ? LocalAgentError::InvalidRequest : error};
        }
        return std::move(*response->health);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentHealthResult
WindowsNamedPipeAgentClient::counterHealth()
{
    try {
        auto context = requestContext({});
        const bool egressProof = supportsEgressProof();
        context.command = egressProof ? LocalAgentCommand::EgressHealth : LocalAgentCommand::CounterHealth;
        const bool extended = egressProof && configuration_.enableNameRulesDnsState &&
            std::chrono::steady_clock::now() >= retryNameRulesDnsExtensionAt_.load();
        std::optional<LocalAgentWireResponse> response;
        if (extended) response = call(encodeEgressHealthWithNameRulesDnsRequest(context), context);
        if (!extended || !response || response->error == LocalAgentError::InvalidRequest) {
            response = call(egressProof ? encodeEgressProofRequest(context, LocalAgentCommand::EgressHealth)
                                        : encodeCounterHealthRequest(context), context);
            // Old agents can close the pipe on an unknown extension request.
            // A valid legacy reply backs off future attempts on this client.
            if (extended && response && response->counterHealth) {
                retryNameRulesDnsExtensionAt_ = std::chrono::steady_clock::now() + std::chrono::seconds(60);
            }
        }
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable, .unanswered = true};
        }
        if (response->protection && response->protection->error != protection::ProtectionError::None)
            return {.error = effectiveResponseError(*response)};
        if (response->counterHealth.has_value()) {
            return std::move(*response->counterHealth);
        }
        if (response->error == LocalAgentError::InvalidRequest ||
            response->error ==
                LocalAgentError::CapabilityUnavailable) {
            auto legacy = sessionHealth();
            if (legacy.snapshot.has_value()) {
                legacy.snapshot->counterIdentity = {};
            }
            return legacy;
        }
        return {.error = response->error};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentTunnelRouteResult WindowsNamedPipeAgentClient::tunnelRoute()
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::GetTunnelRoute);
        auto response = call(encodeGetTunnelRouteRequest(context), context);
        if (!response) return {.error = LocalAgentError::Unavailable};
        if (response->error != LocalAgentError::None) return {.error = response->error};
        if (!response->tunnelRoute) {
            lastError_ = WindowsNamedPipeClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return {.route = std::move(response->tunnelRoute)};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

ConnectionDiagnosticCapabilities WindowsNamedPipeAgentClient::diagnosticCapabilities()
{
    try {
        const ConnectionDiagnosticIpcBudget budget(std::chrono::steady_clock::now(), configuration_.connectTimeout, configuration_.requestTimeout);
        auto context = diagnosticRequestContext(budget);
        context.command = LocalAgentCommand::DiagnosticCapabilities;
        auto response = call(encodeDiagnosticCapabilitiesRequest(context), context, budget.deadline());
        if (!response || response->error != LocalAgentError::None || !response->diagnosticCapabilities) return {};
        return *response->diagnosticCapabilities;
    } catch (...) { return {}; }
}

ProtectionSnapshot WindowsNamedPipeAgentClient::protectionStatus()
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::ProtectionStatus);
        const auto response = call(encodeProtectionStatusRequest(context, true), context);
        if (!response || response->error != LocalAgentError::None || !response->protection) return {};
        return *response->protection;
    } catch (...) { return {}; }
}
ProtectionSnapshot WindowsNamedPipeAgentClient::protectionStatusForExplicitStart()
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::ProtectionStatus);
        const auto response = call(encodeExplicitStartProtectionStatusRequest(context), context);
        if (!response || response->error != LocalAgentError::None || !response->protection) return {};
        return *response->protection;
    } catch (...) { return {}; }
}
ProtectionSnapshot WindowsNamedPipeAgentClient::protectionStatusForOwnerRelease()
{
    ownerReleaseStatusCapabilityRefused_ = false;
    try {
        auto context = requestContext({}, LocalAgentCommand::ProtectionStatus);
        context.deadline = (std::min)(context.deadline,
            boundedLocalAgentDeadline(std::chrono::steady_clock::now(), LocalAgentOwnerReleaseStatusBudget));
        context.deadlineUnixMilliseconds = (std::min)(context.deadlineUnixMilliseconds,
            unixMilliseconds() + LocalAgentOwnerReleaseStatusBudget.count());
        const auto response = call(encodeProtectionStatusRequest(context, true), context, std::nullopt, true);
        ownerReleaseStatusCapabilityRefused_ = response && response->error == LocalAgentError::CapabilityUnavailable;
        if (!response || response->error != LocalAgentError::None || !response->protection) return {};
        return *response->protection;
    } catch (...) { return {}; }
}
ProtectionSnapshot WindowsNamedPipeAgentClient::protectionStatusForReconnect(const protection::Generation epoch)
{
    try {
        auto context = requestContext({}, LocalAgentCommand::ReconnectProtectionStatus);
        context.deadline = (std::min)(context.deadline,
            boundedLocalAgentDeadline(std::chrono::steady_clock::now(), LocalAgentOwnerReleaseStatusBudget));
        context.deadlineUnixMilliseconds = (std::min)(context.deadlineUnixMilliseconds,
            unixMilliseconds() + LocalAgentOwnerReleaseStatusBudget.count());
        // A fresh native observation may wait for a policy mutation. Keep it
        // on the mode worker so owner discovery/Stop always has its own lane.
        const auto response = call(encodeProtectionReconnectStatusRequest(context, epoch), context,
            std::nullopt, false, false, nullptr, true);
        if (!response || response->error != LocalAgentError::None || !response->protection) return {};
        return *response->protection;
    } catch (...) { return {}; }
}
UpdatePrepareResult WindowsNamedPipeAgentClient::prepareUpdate(const UpdatePrepareRequest& prepare)
{
    try {
        const auto context=requestContext(updatePrepareIdempotencyKey(prepare), LocalAgentCommand::UpdatePrepare);
        const auto response=call(encodeUpdatePrepareRequest(context,prepare),context);
        if(!response)return {};
        if(response->error!=LocalAgentError::None)return {.error=response->error};
        if(!response->updatePrepare || response->updatePrepare->operationId!=prepare.operationId)return {.error=LocalAgentError::InvalidRequest};
        return *response->updatePrepare;
    }catch(...){return {};}
}

ProtectionSnapshot WindowsNamedPipeAgentClient::mutateProtection(
    const ProtectionOperation operation, const ProtectionMutation request, std::string idempotencyKey)
{
    protectionMutationCapabilityRefused_ = false;
    try {
        const auto context = requestContext(std::move(idempotencyKey),
            operation == ProtectionOperation::DisconnectProtected ? LocalAgentCommand::DisconnectProtected
                : static_cast<LocalAgentCommand>(24U + static_cast<unsigned>(operation)));
        const bool disableBlocking = operation == ProtectionOperation::SetMode &&
            request.mode == protection::ProtectionMode::NoBlocking;
        auto response = call(encodeProtectionMutationRequest(context, operation, request), context,
            std::nullopt, disableBlocking || operation == ProtectionOperation::Release,
            false, nullptr, operation == ProtectionOperation::SetMode);
        // 0.4.5 has the protection lane but admits only Status/NoBlocking.
        // Its explicit refusal permits the original owner-release command on
        // the primary lane, within the same absolute request budget.
        if (operation == ProtectionOperation::Release && response &&
            response->error == LocalAgentError::CapabilityUnavailable)
            response = call(encodeProtectionMutationRequest(context, operation, request), context);
        protectionMutationCapabilityRefused_ = response && response->error == LocalAgentError::CapabilityUnavailable;
        if (!response || response->error != LocalAgentError::None || !response->protection) return {};
        return *response->protection;
    } catch (...) { return {}; }
}

ConnectionDiagnosticJobResult WindowsNamedPipeAgentClient::diagnosticResponse(std::optional<LocalAgentWireResponse> response)
{
    if (!response) return {.error = ConnectionDiagnosticError::Unavailable};
    if (response->error != LocalAgentError::None) {
        const auto error = response->error == LocalAgentError::CapabilityUnavailable ? ConnectionDiagnosticError::CapabilityUnavailable
            : response->error == LocalAgentError::AuthenticationRequired ? ConnectionDiagnosticError::OwnerMismatch
            : response->error == LocalAgentError::InvalidRequest ? ConnectionDiagnosticError::InvalidRequest : ConnectionDiagnosticError::Unavailable;
        return {.error = error};
    }
    if (!response->diagnosticJob) {
        lastError_ = WindowsNamedPipeClientError::InvalidResponse;
        return {.error = ConnectionDiagnosticError::InvalidResponse};
    }
    return std::move(*response->diagnosticJob);
}

DiagnosticStartResult WindowsNamedPipeAgentClient::startConnectionDiagnostic(OpaqueOperationId operation)
{
    if (!isCanonicalDiagnosticId(operation)) return {.error = ConnectionDiagnosticError::InvalidRequest};
    try {
        const ConnectionDiagnosticIpcBudget budget(std::chrono::steady_clock::now(), configuration_.connectTimeout, configuration_.requestTimeout);
        auto context = diagnosticRequestContext(budget);
        context.command = LocalAgentCommand::StartConnectionDiagnostic;
        return diagnosticResponse(call(encodeStartConnectionDiagnosticRequest(context, operation), context, budget.deadline()));
    } catch (...) { return {.error = ConnectionDiagnosticError::Unavailable}; }
}

DiagnosticPollResult WindowsNamedPipeAgentClient::pollConnectionDiagnostic(OpaqueJobId job)
{
    if (!isCanonicalDiagnosticId(job)) return {.error = ConnectionDiagnosticError::InvalidRequest};
    try {
        const ConnectionDiagnosticIpcBudget budget(std::chrono::steady_clock::now(), configuration_.connectTimeout, configuration_.requestTimeout);
        auto context = diagnosticRequestContext(budget);
        context.command = LocalAgentCommand::PollConnectionDiagnostic;
        auto result = diagnosticResponse(call(encodePollConnectionDiagnosticRequest(context, job), context, budget.deadline()));
        if (result.succeeded() && result.status->job != job) return {.error = ConnectionDiagnosticError::InvalidResponse};
        return result;
    } catch (...) { return {.error = ConnectionDiagnosticError::Unavailable}; }
}

DiagnosticCancelResult WindowsNamedPipeAgentClient::cancelConnectionDiagnostic(OpaqueJobId job)
{
    if (!isCanonicalDiagnosticId(job)) return {.error = ConnectionDiagnosticError::InvalidRequest};
    try {
        const ConnectionDiagnosticIpcBudget budget(std::chrono::steady_clock::now(), configuration_.connectTimeout, configuration_.requestTimeout);
        auto context = diagnosticRequestContext(budget);
        context.command = LocalAgentCommand::CancelConnectionDiagnostic;
        auto result = diagnosticResponse(call(encodeCancelConnectionDiagnosticRequest(context, job), context, budget.deadline()));
        if (result.succeeded() && result.status->job != job) return {.error = ConnectionDiagnosticError::InvalidResponse};
        return result;
    } catch (...) { return {.error = ConnectionDiagnosticError::Unavailable}; }
}

LocalAgentTunnelRouteResult WindowsNamedPipeAgentClient::diagnosticTunnelRoute()
{
    try {
        const ConnectionDiagnosticIpcBudget budget(std::chrono::steady_clock::now(), configuration_.connectTimeout, configuration_.requestTimeout);
        auto context = diagnosticRequestContext(budget);
        context.command = LocalAgentCommand::DiagnosticTunnelRoute;
        auto response = call(encodeDiagnosticTunnelRouteRequest(context), context, budget.deadline());
        if (!response) return {.error = LocalAgentError::Unavailable};
        if (response->error != LocalAgentError::None) return {.error = response->error};
        if (!response->tunnelRoute) { lastError_ = WindowsNamedPipeClientError::InvalidResponse; return {.error = LocalAgentError::InvalidRequest}; }
        return {.route = std::move(response->tunnelRoute)};
    } catch (...) { return {.error = LocalAgentError::Unavailable}; }
}

LocalAgentStandbyCapabilities
WindowsNamedPipeAgentClient::extensionCapabilities()
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::ExtensionCapabilities);
        LocalAgentError admission = LocalAgentError::None;
        auto response = call(
            encodeExtensionCapabilitiesRequest(context),
            context, std::nullopt, false, false, &admission);
        if (!response) return {.admissionError = admission == LocalAgentError::None
            ? LocalAgentError::Unavailable : admission};
        if (response->error != LocalAgentError::None) return {.admissionError=response->error};
        if (!response->extensionCapabilities) return {.admissionError=LocalAgentError::InvalidRequest};
        return std::move(*response->extensionCapabilities);
    } catch (...) {
        return {.admissionError=LocalAgentError::Unavailable};
    }
}

LocalAgentStandbyResult WindowsNamedPipeAgentClient::prepareStandby(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey)
{
    return prepareStandby(std::move(selection), std::move(idempotencyKey), SplitTunnelPolicy{});
}

LocalAgentStandbyResult WindowsNamedPipeAgentClient::prepareStandby(
    LocalAgentSessionSelection selection, std::string idempotencyKey, SplitTunnelPolicy policy)
{
    if (!isValidSplitTunnelPolicy(policy)) return {.error = LocalAgentError::InvalidRequest};
    if (policy.applicationsMode != SplitTunnelMode::Off && !supportsApplicationSplitTunnel())
        return {.error = LocalAgentError::CapabilityUnavailable};
    if ((policy.mode == SplitTunnelMode::Include || !policy.domains.empty()) && !supportsInverseSplitTunnel())
        return {.error = LocalAgentError::CapabilityUnavailable};
    if (policy.applicationsMode != SplitTunnelMode::Off) applicationPolicyMayBeRetained_.store(true);
    try {
        auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::PrepareStandby);
        context.standbySelection = &selection;
        auto response = call(
            encodePrepareStandbyRequest(context, selection, policy),
            context);
        if (!response) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->standby.has_value()) {
            lastError_ =
                WindowsNamedPipeClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return std::move(*response->standby);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentStandbyHealthResult
WindowsNamedPipeAgentClient::standbyHealth()
{
    try {
        const bool egressProof = supportsEgressProof();
        const auto context = requestContext({}, egressProof
            ? LocalAgentCommand::StandbyHealthProof : LocalAgentCommand::StandbyHealth);
        auto response = egressProof ? readStandbyProof(context) : call(encodeStandbyHealthRequest(context), context);
        if (!response) {
            return {.error = LocalAgentError::Unavailable, .unanswered = true};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->standbyHealth.has_value()) {
            lastError_ =
                WindowsNamedPipeClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return std::move(*response->standbyHealth);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

std::optional<LocalAgentWireResponse> WindowsNamedPipeAgentClient::readStandbyProof(
    const TimedRequestContext& context, const LocalAgentTunnelIdentity* expectedReserve)
{
    using Details = LocalAgentStandbyProofDetails;
    const auto now = std::chrono::steady_clock::now();
    const bool renegotiate = now >= retryStandbyProofExtensionAt_.load();
    const auto maximum = renegotiate ? Details::Kind : standbyProofDetails_.load();
    std::optional<LocalAgentWireResponse> response;
    for (const auto details : {Details::Kind, Details::Diagnostics, Details::Age, Details::None}) {
        if (details > maximum || (details == Details::None && expectedReserve)) continue;
        response = call(encodeStandbyProofRequest(context, expectedReserve, details), context);
        if (!response || response->error == LocalAgentError::InvalidRequest) continue;
        if (response->standbyHealth && (renegotiate || details < maximum)) {
            // Older services can close the pipe on unknown extensions. Cache
            // the working shape briefly so an agent upgrade can be discovered.
            standbyProofDetails_ = details;
            retryStandbyProofExtensionAt_ = details == Details::Kind
                ? std::chrono::steady_clock::time_point{} : now + std::chrono::seconds(60);
        }
        break;
    }
    return response;
}

void WindowsNamedPipeAgentClient::refreshStandbyEgressProof(const LocalAgentTunnelIdentity& expectedReserve)
{
    try {
        if (!supportsEgressProof()) return;
        const auto context = requestContext({}, LocalAgentCommand::StandbyHealthProof);
        (void)readStandbyProof(context, &expectedReserve);
    } catch (...) {}
}

LocalAgentPromotionResult WindowsNamedPipeAgentClient::promoteStandby(
    LocalAgentTunnelIdentity expectedActive,
    LocalAgentTunnelIdentity expectedReserve,
    std::string idempotencyKey)
{
    try {
        auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::PromoteStandby);
        context.standbySelection = &expectedReserve.selection;
        auto response = call(
            encodePromoteStandbyRequest(
                context, expectedActive, expectedReserve),
            context);
        if (!response) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->promotion.has_value()) {
            lastError_ =
                WindowsNamedPipeClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return std::move(*response->promotion);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentStandbyResult WindowsNamedPipeAgentClient::dropStandby(
    LocalAgentTunnelIdentity expectedReserve,
    std::string idempotencyKey)
{
    try {
        auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::DropStandby);
        context.standbySelection = &expectedReserve.selection;
        auto response = call(
            encodeDropStandbyRequest(context, expectedReserve),
            context);
        if (!response) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->standby.has_value()) {
            lastError_ =
                WindowsNamedPipeClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return std::move(*response->standby);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentResult WindowsNamedPipeAgentClient::setSplitTunnelPolicy(SplitTunnelPolicy policy)
{
    bool outcomeUnknown = false;
    try {
        if (!isValidSplitTunnelPolicy(policy)) {
            return {.error = LocalAgentError::InvalidRequest};
        }
        if (policy.applicationsMode != SplitTunnelMode::Off && !supportsApplicationSplitTunnel(false))
            return {.error = LocalAgentError::CapabilityUnavailable};
        if ((policy.mode == SplitTunnelMode::Include || !policy.domains.empty()) && !supportsInverseSplitTunnel(false))
            return {.error = LocalAgentError::CapabilityUnavailable};
        bool applicationExtension = false;
        if (configuration_.enableApplicationSplitTunnel && policy.applicationsMode == SplitTunnelMode::Off) {
            // A negative readiness response still proves the modern repair
            // grammar. An older inverse-only service must receive legacy Off.
            (void)supportsApplicationSplitTunnel();
            applicationExtension = applicationSplitExtensionSupported_.load();
        }
        const bool applicationUpdate = policy.applicationsMode != SplitTunnelMode::Off ||
            applicationPolicyMayBeRetained_.load() || applicationExtension;
        if (policy.applicationsMode != SplitTunnelMode::Off) applicationPolicyMayBeRetained_.store(true);
        const auto context = requestContext({}, LocalAgentCommand::SetSplitTunnelPolicy);
        auto response = call(encodeSetSplitTunnelPolicyRequest(context, policy, applicationUpdate), context,
            std::nullopt, false, false, nullptr, false,
            policy.applicationsMode != SplitTunnelMode::Off ? &outcomeUnknown : nullptr);
        if (!response) return {.error = LocalAgentError::Unavailable, .policyOutcomeUnknown = outcomeUnknown};
        if (response->protection)
            return {.error = response->protection->error == protection::ProtectionError::None
                ? LocalAgentError::Rejected : protectionLocalError(response->protection->error)};
        if (response->error == LocalAgentError::None && policy.applicationsMode == SplitTunnelMode::Off)
            applicationPolicyMayBeRetained_.store(false);
        return {.error = response->error};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable, .policyOutcomeUnknown = outcomeUnknown};
    }
}

OpenVpnLanStatus WindowsNamedPipeAgentClient::lanResponse(std::optional<LocalAgentWireResponse> response)
{
    // No LAN endpoint at all: the service runs without the OpenVPN LAN
    // component (it publishes the endpoint only with a configured session),
    // so there is no LAN tunnel to be unsure about.
    if (!response && lastError_ == WindowsNamedPipeClientError::ConnectFailure) {
        return {.error = LocalAgentError::CapabilityUnavailable, .errorCode = "lan_unavailable"};
    }
    if (!response) return {.error = LocalAgentError::Unavailable, .errorCode = "lan_ipc_failure"};
    if (response->error != LocalAgentError::None) return {.error = response->error,
        .errorCode = response->error == LocalAgentError::CapabilityUnavailable ? "lan_unavailable" : "lan_ipc_failure"};
    if (!response->openVpnLanStatus) {
        lastError_ = WindowsNamedPipeClientError::InvalidResponse;
        return {.error = LocalAgentError::InvalidRequest, .errorCode = "lan_ipc_failure"};
    }
    return std::move(*response->openVpnLanStatus);
}

OpenVpnLanStatus WindowsNamedPipeAgentClient::openVpnLanStatus()
{
    try {
        const auto context = requestContext({}, LocalAgentCommand::OpenVpnLanStatus);
        LocalAgentError transportError{};
        auto response = call(encodeOpenVpnLanStatusRequest(context), context, std::nullopt, false, false, &transportError);
        if (!response) return {.error = transportError, .errorCode = "lan_ipc_failure"};
        return lanResponse(std::move(response));
    } catch (...) { return {.error = LocalAgentError::Unavailable, .errorCode = "lan_ipc_failure"}; }
}

OpenVpnLanStatus WindowsNamedPipeAgentClient::connectOpenVpnLan(
    OpenVpnLanConnectRequest request, std::string idempotencyKey)
{
    if (!isValidOpenVpnLanConnectRequest(request) ||
        !isValidOpenVpnLanIdempotencyKey(OpenVpnLanOperation::Connect, idempotencyKey))
        return {.error = LocalAgentError::InvalidRequest, .errorCode = "lan_invalid_request"};
    try {
        const auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::ConnectOpenVpnLan);
        return lanResponse(call(encodeConnectOpenVpnLanRequest(context, request), context));
    } catch (...) { return {.error = LocalAgentError::Unavailable, .errorCode = "lan_ipc_failure"}; }
}

OpenVpnLanStatus WindowsNamedPipeAgentClient::disconnectOpenVpnLan(std::string idempotencyKey)
{
    if (!isValidOpenVpnLanIdempotencyKey(OpenVpnLanOperation::Disconnect, idempotencyKey))
        return {.error = LocalAgentError::InvalidRequest, .errorCode = "lan_invalid_request"};
    try {
        const auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::DisconnectOpenVpnLan);
        return lanResponse(call(encodeDisconnectOpenVpnLanRequest(context), context));
    } catch (...) { return {.error = LocalAgentError::Unavailable, .errorCode = "lan_ipc_failure"}; }
}

OpenVpnLanStatus WindowsNamedPipeAgentClient::releaseOpenVpnLanProtection(std::string idempotencyKey)
{
    if (!isValidOpenVpnLanIdempotencyKey(OpenVpnLanOperation::ReleaseProtection, idempotencyKey))
        return {.error = LocalAgentError::InvalidRequest, .errorCode = "lan_invalid_request"};
    try {
        const auto context = requestContext(std::move(idempotencyKey), LocalAgentCommand::ReleaseOpenVpnLanProtection);
        return lanResponse(call(encodeReleaseOpenVpnLanProtectionRequest(context), context));
    } catch (...) { return {.error = LocalAgentError::Unavailable, .errorCode = "lan_ipc_failure"}; }
}

std::optional<LocalAgentWireResponse>
WindowsNamedPipeAgentClient::call(
    LocalAgentWireBytes frame,
    const TimedRequestContext& context,
    std::optional<std::chrono::steady_clock::time_point> diagnosticDeadline,
    const bool protectionLane, const bool cancellationLane, LocalAgentError* admissionError,
    const bool protectionModeLane, bool* policyOutcomeUnknown)
{
    const auto trace = diagnostics::requestTrace(context.requestId, static_cast<std::uint64_t>(context.command));
    const auto standby = standbyPhase(context.command);
    const auto requestedCandidate = standbyCandidateFingerprint(context.standbySelection);
    if (standby == diagnostics::StandbyPhase::Prepare && requestedCandidate && diagnostics::standbyDiagnosticProtocol) {
        std::scoped_lock lock(standbyDiagnosticsMutex_);
        standbyCandidateFingerprint_ = requestedCandidate;
        standbyProtocolCode_ = diagnostics::standbyDiagnosticProtocol;
    }
    const auto recordStandby = [&](const LocalAgentWireResponse* response, const auto transport, const auto error) {
        if (standby == diagnostics::StandbyPhase::None) return;
        const auto observedCandidate = response ? standbyCandidateFingerprint(standbyResponseSelection(*response)) : 0U;
        auto candidate = requestedCandidate ? requestedCandidate : observedCandidate;
        std::uint64_t protocol = 0U;
        {
            std::scoped_lock lock(standbyDiagnosticsMutex_);
            if (candidate == 0U) candidate = standbyCandidateFingerprint_;
            if (candidate == standbyCandidateFingerprint_) {
                protocol = standbyProtocolCode_;
                if (response && ((standby == diagnostics::StandbyPhase::Drop && response->standby && response->standby->succeeded() &&
                        response->standby->status.state == LocalAgentStandbyState::Empty) ||
                    (standby == diagnostics::StandbyPhase::Promote && response->promotion && response->promotion->succeeded()))) {
                    standbyCandidateFingerprint_ = 0U;
                    standbyProtocolCode_ = 0U;
                }
            }
            recordStandbyResult(standby, trace, candidate, protocol, response, standbyHealthLog_, transport, error);
        }
    };
    struct CallDiagnostics {
        diagnostics::RequestTrace trace;
        const std::wstring& pipeName;
        std::optional<std::size_t> slot;
        bool modeLane;
        diagnostics::PollLog::Outcome outcome{};
        std::optional<diagnostics::DiagnosticPhaseBatch> batch;
        WindowsNamedPipeClientError transport{WindowsNamedPipeClientError::ReadFailure};
        LocalAgentError error{LocalAgentError::Unavailable};
        std::uint64_t purpose{diagnostics::currentRequestPurpose};
        void begin() const noexcept {
            diagnostics::record(diagnostics::Event::AgentCallBegin, {
                {diagnostics::Field::RequestCorrelation, trace.correlation},
                {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
                {diagnostics::Field::Command, trace.command},
                {diagnostics::Field::Operation, purpose},
            });
        }
        ~CallDiagnostics() {
            if (slot) {
                outcome[17] = static_cast<std::uint64_t>(error);
                outcome[18] = static_cast<std::uint64_t>(transport);
                if (!recordClientPollDetail(*slot, modeLane, outcome, trace, pipeName, batch->required())) {
                    batch->discard();
                    diagnostics::captureRequestTrace(trace, false);
                    return;
                }
                // Only a completed read can be compared. Its original start
                // is used for elapsed time even though the pair is emitted here.
                begin();
            }
            diagnostics::captureRequestTrace(trace);
            diagnostics::record(diagnostics::Event::AgentCallEnd, {
                {diagnostics::Field::RequestCorrelation, trace.correlation},
                {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
                {diagnostics::Field::Command, trace.command},
                {diagnostics::Field::Operation, purpose},
                {diagnostics::Field::DurationMicroseconds,
                    diagnostics::spanMicroseconds(diagnostics::SpanClock::now() - trace.started)},
                {diagnostics::Field::Error, static_cast<std::uint64_t>(transport)},
                {diagnostics::Field::AgentError, static_cast<std::uint64_t>(error)},
                {diagnostics::Field::Success, transport == WindowsNamedPipeClientError::None && error == LocalAgentError::None},
            });
        }
    } callDiagnostics{trace, configuration_.pipeName,
        !protectionLane && !context.keepDiagnosticDetail &&
                diagnostics::currentRequestPurpose < 2U
            ? requestPollSlot(context.command) : std::nullopt, protectionModeLane};
    if (callDiagnostics.slot) callDiagnostics.batch.emplace();
    else callDiagnostics.begin();
    const WireBytesWiper wipeFrame{frame};
    lastError_ = WindowsNamedPipeClientError::None;
    if(admissionError)*admissionError=LocalAgentError::None;
    // This cause belongs to this call. Another concurrent status/cancel request
    // may overwrite lastError_, so capabilities must not infer from that atomic.
    const auto fail=[&](WindowsNamedPipeClientError transport,LocalAgentError cause=LocalAgentError::Unavailable)
        ->std::optional<LocalAgentWireResponse>{
        recordStandby(nullptr, transport, cause);
        callDiagnostics.transport=transport;callDiagnostics.error=cause;
        lastError_=transport;if(admissionError)*admissionError=cause;return std::nullopt;
    };
    DiagnosticCallReservation reservation(diagnosticDeadline.has_value());
    const auto deadline = diagnosticDeadline
        ? (std::min)(context.deadline, *diagnosticDeadline) : context.deadline;
    if (!reservation.admitted || std::chrono::steady_clock::now() >= deadline) {
        return fail(WindowsNamedPipeClientError::ReadFailure);
    }
    // Prioritize a queued first-health RPC before queued optional route/API
    // discovery. A call already admitted to the pipe remains indivisible,
    // including fresh environment validation and its durable ACK. Deadline
    // expiry removes the waiter without opening a pipe or extending its budget.
    const auto ordinaryQueue = !protectionLane && !cancellationLane && !protectionModeLane
        ? ordinaryQueue_ : nullptr;
    std::optional<detail::WindowsNamedPipeRequestQueue::Reservation> queued;
    if (ordinaryQueue) {
        const auto started = std::chrono::steady_clock::now();
        const bool firstProof = diagnostics::currentRequestPurpose == 2U &&
            (context.command == LocalAgentCommand::SessionHealth ||
             context.command == LocalAgentCommand::CounterHealth ||
             context.command == LocalAgentCommand::EgressProofCapabilities ||
             context.command == LocalAgentCommand::EgressHealth);
        std::function<bool()> canceled;
        if (context.command == LocalAgentCommand::ConnectSession) canceled = [&] {
            std::lock_guard lock(connectCancellationMutex_);
            return activeConnectKey_ != context.idempotencyKey || activeConnectCancellationRequested_;
        };
        const bool recovery = diagnostics::currentRequestPurpose == diagnostics::RecoveryRequestPurpose;
        queued.emplace(*ordinaryQueue, deadline, firstProof, canceled, recovery);
        diagnostics::record(diagnostics::Event::ConnectPhase, {
            {diagnostics::Field::RequestCorrelation, trace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
            {diagnostics::Field::Command, trace.command},
            {diagnostics::Field::Operation, 786U},
            {diagnostics::Field::NativeSubstep, queued->admitted() ? 0U : canceled && canceled() ? 2U : 1U},
            {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(
                std::chrono::steady_clock::now() - started)},
            {diagnostics::Field::Success, queued->admitted()},
        });
        if (!queued->admitted()) return fail(WindowsNamedPipeClientError::ReadFailure);
    }
    auto transport = configuration_;
    if (protectionModeLane) transport.pipeName += L"-protection-mode";
    else if (cancellationLane) transport.pipeName += L"-cancel";
    else if (protectionLane) transport.pipeName += L"-protection";
    DWORD openError{};
    auto pipe = openClientPipe(transport, (std::min)(deadline,
        boundedLocalAgentDeadline(std::chrono::steady_clock::now(), configuration_.connectTimeout)),
        &openError, protectionModeLane || context.command == LocalAgentCommand::OpenVpnLanStatus);
    if (!pipe && protectionModeLane && openError == ERROR_FILE_NOT_FOUND) {
        // Old services have no mode endpoint. No request/handshake was sent,
        // so the original endpoint is safe to try within the same deadline.
        // Current services reject mode on their owner-only escape worker.
        transport = configuration_;
        if (protectionLane) transport.pipeName += L"-protection";
        pipe = openClientPipe(transport, (std::min)(deadline,
            boundedLocalAgentDeadline(std::chrono::steady_clock::now(), configuration_.connectTimeout)), &openError);
    }
    // Every instance taken still means a running service. Only a full wait
    // without the endpoint reports it gone; the short optional probe does not.
    if (!pipe && openError == ERROR_PIPE_BUSY) ordinaryQueue_->refreshEndpoint(processStillRunning);
    else if (!pipe && ordinaryQueue && openError == ERROR_FILE_NOT_FOUND &&
        context.command != LocalAgentCommand::OpenVpnLanStatus) ordinaryQueue_->observeEndpoint(0U);
    if (!pipe.has_value()) {
        clearWireBytes(frame);
        if (openError == ERROR_ACCESS_DENIED ||
            ((openError == ERROR_FILE_NOT_FOUND || openError == ERROR_PIPE_BUSY) &&
                std::chrono::steady_clock::now() < deadline && installedAgentPipeStartupRefused(transport)))
            return fail(WindowsNamedPipeClientError::ServerIdentityRejected, LocalAgentError::AuthenticationRequired);
        return fail(WindowsNamedPipeClientError::ConnectFailure);
    }
    if (!verifyPipeServer(pipe->get(), transport, deadline)) {
        clearWireBytes(frame);
        return fail(WindowsNamedPipeClientError::ServerIdentityRejected,LocalAgentError::AuthenticationRequired);
    }
    ULONG serverProcess = 0U;
    if (GetNamedPipeServerProcessId(pipe->get(), &serverProcess)) ordinaryQueue_->observeEndpoint(serverProcess);
    if (!performClientHandshake(pipe->get(), deadline)) {
        clearWireBytes(frame);
        return fail(WindowsNamedPipeClientError::HandshakeFailure,LocalAgentError::InvalidRequest);
    }
    // SetPolicy can commit before the ACK receipt. An interrupted write can
    // race delivery, so treat every unconfirmed exchange from here as unknown.
    if (policyOutcomeUnknown) *policyOutcomeUnknown = true;
    const IoResult writeResult =
        writeFrame(pipe->get(), frame, deadline);
    clearWireBytes(frame);
    if (writeResult != IoResult::Success) {
        return fail(WindowsNamedPipeClientError::WriteFailure);
    }

    LocalAgentWireBytes responseFrame;
    const auto readResult = readFrame(pipe->get(), responseFrame, deadline);
    if (readResult != IoResult::Success) {
        // A stopped or crashed service closes its pipe; the next call decides.
        if (readResult == IoResult::PeerClosed && ordinaryQueue) ordinaryQueue_->observeEndpoint(0U);
        const bool closedOptionalQuery = readResult == IoResult::PeerClosed &&
            (context.command == LocalAgentCommand::LiveRoutingRulesCapabilities ||
             context.command == LocalAgentCommand::LiveApplicationPolicyCapabilities);
        return fail(WindowsNamedPipeClientError::ReadFailure, closedOptionalQuery
            ? LocalAgentError::CapabilityUnavailable : LocalAgentError::Unavailable);
    }
    auto decoded = decodeLocalAgentResponse(responseFrame);
    clearWireBytes(responseFrame);
    if (!decoded.decoded()) {
        return fail(WindowsNamedPipeClientError::InvalidResponse,decoded.error==LocalAgentError::ProtocolVersionMismatch
            ? LocalAgentError::ProtocolVersionMismatch:LocalAgentError::InvalidRequest);
    }
    if (decoded.value->requestId != context.requestId) {
        return fail(WindowsNamedPipeClientError::MismatchedResponse,LocalAgentError::InvalidRequest);
    }
    auto acknowledgement =
        encodeResponseAcknowledgement(context.requestId);
    const IoResult acknowledgementResult =
        writeFrame(pipe->get(), acknowledgement, deadline);
    clearWireBytes(acknowledgement);
    if (acknowledgementResult != IoResult::Success) {
        return fail(WindowsNamedPipeClientError::WriteFailure);
    }
    LocalAgentWireBytes receiptFrame;
    if (readFrame(
            pipe->get(), receiptFrame, deadline) !=
        IoResult::Success) {
        return fail(WindowsNamedPipeClientError::ReadFailure);
    }
    const auto receipt =
        decodeResponseAcknowledgementReceipt(
            receiptFrame);
    clearWireBytes(receiptFrame);
    if (!receipt.decoded() ||
        *receipt.value != context.requestId) {
        return fail(WindowsNamedPipeClientError::MismatchedResponse,LocalAgentError::InvalidRequest);
    }
    callDiagnostics.transport = WindowsNamedPipeClientError::None;
    callDiagnostics.error = effectiveResponseError(*decoded.value);
    if (callDiagnostics.slot) callDiagnostics.outcome = requestPollOutcome(context.command, *decoded.value);
    recordStandby(&*decoded.value, callDiagnostics.transport, callDiagnostics.error);
    return std::move(*decoded.value);
}

WindowsNamedPipeClientError
WindowsNamedPipeAgentClient::lastError() const noexcept
{
    return lastError_.load();
}

WindowsNamedPipeAgentClient::TimedRequestContext
WindowsNamedPipeAgentClient::requestContext(
    std::string idempotencyKey, const LocalAgentCommand command)
{
    const auto admitted = std::chrono::steady_clock::now();
    const auto wall = unixMilliseconds();
    const auto commandBudget = localAgentCommandBudget(command, configuration_.requestTimeout,
        configuration_.nativeConnectTimeout, configuration_.nativeCleanupTimeout);
    const auto deadline = (std::min)(boundedLocalAgentDeadline(admitted, commandBudget),
        diagnostics::currentRequestDeadline);
    const auto budget = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - admitted);
    const auto timeout = budget.count();
    if (timeout <= 0 ||
        timeout >
            (std::numeric_limits<std::int64_t>::max)() -
                wall) {
        throw std::runtime_error("invalid request deadline");
    }
    TimedRequestContext result;
    result.command = command;
    result.requestId = requestIds_.nextUuid();
    result.deadlineUnixMilliseconds = wall + timeout;
    result.idempotencyKey = std::move(idempotencyKey);
    result.deadline = deadline;
    return result;
}

WindowsNamedPipeAgentClient::TimedRequestContext WindowsNamedPipeAgentClient::diagnosticRequestContext(const ConnectionDiagnosticIpcBudget& budget)
{
    const auto remaining = budget.remaining(std::chrono::steady_clock::now());
    if (remaining <= std::chrono::milliseconds::zero()) throw std::runtime_error("diagnostic admission expired");
    auto result = requestContext({});
    result.deadline = (std::min)(result.deadline, budget.deadline());
    result.deadlineUnixMilliseconds = unixMilliseconds() + remaining.count();
    if (budget.remaining(std::chrono::steady_clock::now()) <= std::chrono::milliseconds::zero()) throw std::runtime_error("diagnostic preparation expired");
    return result;
}

WindowsNamedPipeAgentServer::WindowsNamedPipeAgentServer(
    WindowsNamedPipeServerConfiguration configuration)
    : configuration_(std::move(configuration)),
      validityLease_(configuration_.validityClock)
{
    if ((configuration_.openVpnLanCommandsOnly || configuration_.protectionCommandsOnly ||
            configuration_.ownerReleaseCommandsOnly || configuration_.protectionModeCommandsOnly || configuration_.cancelCommandsOnly) && (configuration_.session || configuration_.stageJournal ||
        configuration_.encryptionIdentityMaterial || configuration_.sharedEncryptionIdentity || !configuration_.capabilities.supportedProtocols.empty() ||
        configuration_.capabilities.sessionCommandsAvailable || configuration_.capabilities.healthCommandAvailable ||
        configuration_.connectionDiagnostics)) {
        throw std::invalid_argument("independent lane cannot own primary VPN state");
    }
    if (configuration_.protectionCommandsOnly &&
        (configuration_.openVpnLanCommandsOnly || configuration_.ownerReleaseCommandsOnly ||
            configuration_.protectionModeCommandsOnly || configuration_.cancelCommandsOnly || configuration_.openVpnLanSession || !configuration_.protectionControl))
        throw std::invalid_argument("protection lane requires only protection control");
    if ((configuration_.ownerReleaseCommandsOnly || configuration_.protectionModeCommandsOnly) &&
        (configuration_.openVpnLanCommandsOnly || configuration_.protectionCommandsOnly ||
            (configuration_.ownerReleaseCommandsOnly && configuration_.protectionModeCommandsOnly) ||
            configuration_.cancelCommandsOnly || configuration_.openVpnLanSession || !configuration_.protectionControl))
        throw std::invalid_argument("owner and mode lanes require separate protection control workers");
    if (configuration_.cancelCommandsOnly &&
        (configuration_.openVpnLanCommandsOnly || configuration_.protectionCommandsOnly ||
            configuration_.ownerReleaseCommandsOnly || configuration_.protectionModeCommandsOnly || configuration_.openVpnLanSession ||
            !configuration_.protectionControl || !configuration_.connectCancellation))
        throw std::invalid_argument("cancel lane requires authenticated cancellation control only");
    if (!configuration_.validityClock) {
        const auto source = std::make_shared<SystemProfileValidityClock>();
        configuration_.validityClock = identityMaterial() != nullptr
            ? std::shared_ptr<IProfileValidityClock>{
                std::make_shared<AuthenticatedProfileValidityClock>(source,
                    *identityMaterial())}
            : source;
    }
    validityLease_ = ProfileValidityLease(configuration_.validityClock);
    const auto clockSample = sampleProfileValidityCapabilities(*configuration_.validityClock);
    configuration_.capabilities.profileBootId =
        clockSample.has_value()
        ? std::optional<std::string>{clockSample->profileBootId} : std::nullopt;
    configuration_.capabilities.profileBootElapsedMilliseconds =
        clockSample.has_value()
        ? std::optional<std::uint64_t>{clockSample->profileBootElapsedMilliseconds} : std::nullopt;
    if (!isValidLocalPipeName(configuration_.pipeName) ||
        !isValidSidString(configuration_.allowedClientSid) ||
        !isCanonicalSha256(
            configuration_.allowedClientImageSha256) ||
        !validCapabilities(configuration_.capabilities) ||
        (identityMaterial() &&
            !isValidAgentEncryptionIdentityMaterial(
                *identityMaterial())) ||
        (!configuration_.capabilities.supportedProtocols.empty() &&
            !identityMaterial()) ||
        (!configuration_.capabilities.supportedProtocols.empty() &&
            !configuration_.stageJournal) ||
        (configuration_.capabilities.
                 sessionCommandsAvailable &&
            !configuration_.session) ||
        (!configuration_.capabilities.
                 sessionCommandsAvailable &&
            configuration_.session) ||
        configuration_.acceptTimeout <=
            std::chrono::milliseconds::zero() ||
        configuration_.requestTimeout <=
            std::chrono::milliseconds::zero() ||
        configuration_.nativeConnectTimeout <= std::chrono::milliseconds::zero() ||
        configuration_.nativeConnectTimeout > LocalAgentNativeConnectBudget ||
        configuration_.nativeCleanupTimeout <= std::chrono::milliseconds::zero() ||
        configuration_.nativeCleanupTimeout > LocalAgentNativeCleanupBudget ||
        (configuration_.connectionDiagnostics && configuration_.diagnosticAuthorizationEpoch == 0U) ||
        configuration_.maximumDeadlineHorizon <=
            std::chrono::milliseconds::zero()) {
        throw std::invalid_argument(
            "invalid named-pipe server configuration");
    }
    if (!configuration_.openVpnLanCommandsOnly && !configuration_.protectionCommandsOnly &&
        !configuration_.ownerReleaseCommandsOnly && !configuration_.protectionModeCommandsOnly &&
        !configuration_.cancelCommandsOnly && !configuration_.userScopes)
        stageRecoveryError_ = recoverJournal();
}

const AgentEncryptionIdentityMaterial* WindowsNamedPipeAgentServer::identityMaterial() const noexcept
{
    return configuration_.sharedEncryptionIdentity ? configuration_.sharedEncryptionIdentity.get() :
        configuration_.encryptionIdentityMaterial ? &*configuration_.encryptionIdentityMaterial : nullptr;
}

WindowsNamedPipeServerResult
WindowsNamedPipeAgentServer::serveOne()
{
    if (!prepareListener()) return WindowsNamedPipeServerResult::IoFailure;
    listenerPreparedForAccept_ = false;
    const auto started = listenerPreparationStarted_;
    RequestDiagnostics requestDiagnostics{configuration_.userScopes, started};
    requestDiagnostics.previousServeEnded = previousServeEnded_;
    requestDiagnostics.previousTrace = previousRequestTrace_;
    const auto pipe = std::static_pointer_cast<UniqueHandle>(preparedListener_);
    requestDiagnostics.listenerCreated = listenerPreparedAt_;
    struct Finished {
        std::chrono::steady_clock::time_point& ended;
        diagnostics::RequestTrace& previous;
        const RequestDiagnostics& current;
        ~Finished() {
            ended = current.result == WindowsNamedPipeServerResult::Served
                ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
            previous = current.trace;
        }
    } finished{previousServeEnded_, previousRequestTrace_, requestDiagnostics};
    requestDiagnostics.acceptStarted = std::chrono::steady_clock::now();
    const IoResult connected = connectServerPipe(
        pipe->get(),
        deadlineAfter(configuration_.acceptTimeout));
    LanAcknowledgementScope lanAcknowledgement;
    struct DisconnectOnExit {
        HANDLE pipe;
        ~DisconnectOnExit() { if (pipe) DisconnectNamedPipe(pipe); }
    } disconnect{connected == IoResult::Success || connected == IoResult::PeerClosed ? pipe->get() : nullptr};
    if (connected == IoResult::Success) requestDiagnostics.accepted = std::chrono::steady_clock::now();
    // Keep the accepted or timed-out handle until the successor is published.
    // A native creation failure leaves the existing handle owned and reusable.
    if (!publishListener()) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 2U}, {diagnostics::Field::Error, listenerError_},
        });
    }
    if (connected == IoResult::TimedOut) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::TimedOut);
    }
    if (connected != IoResult::Success) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
    }
    const ServerStopScope stopScope{configuration_.stopping};
    if (configuration_.userScopes)
        requestDiagnostics.policyScope = configuration_.userScopes->beginRequest();
    requestDiagnostics.policyBegun = std::chrono::steady_clock::now();
    const WindowsProcessImageHashObservationScope imageScope(requestDiagnostics.imageObservation);
    const auto admitted = std::chrono::steady_clock::now();
    // Capture exactly once before handshake and retain the process identity.
    // Legacy peers still use their existing bool verifier when the optional
    // extension is absent or additional held-token capture is unavailable.
    std::optional<WindowsAgentCallerCapture> callerTrust;
    const auto actor = (configuration_.runtimeTrust || configuration_.userScopes || configuration_.protectionControl ||
        (!configuration_.openVpnLanCommandsOnly && configuration_.connectionDiagnostics))
        ? capturePipeClientActor(pipe->get(), configuration_, callerTrust) : std::nullopt;
    if (configuration_.runtimeTrust && (!callerTrust || callerTrust->contractOnly || !callerTrust->current())) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
    }
    const auto capturedProtectionGeneration = configuration_.protectionControl
        ? configuration_.protectionControl->captureGeneration() : protection::Generation{};
    requestDiagnostics.actorCaptured = std::chrono::steady_clock::now();
    if(configuration_.userScopes){
        if(!actor || !configuration_.userScopes->current(*actor)){
            return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
        }
        if(!configuration_.openVpnLanCommandsOnly && !configuration_.protectionCommandsOnly &&
            !configuration_.ownerReleaseCommandsOnly && !configuration_.protectionModeCommandsOnly && !configuration_.cancelCommandsOnly){
            const auto scope=configuration_.userScopes->resolve(*actor);
            if (!scope) return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
            if (restoredScope_ != scope) {
                configuration_.sharedEncryptionIdentity=scope->identity;configuration_.stageJournal=scope->stageJournal;
                configuration_.validityClock=scope->clock;validityLease_=ProfileValidityLease(scope->clock);
                idempotency_.clear();stagedProfile_.reset();pendingAcknowledgement_.reset();
                standbyDiagnosticCandidate_ = 0U;
                standbyDiagnosticProtocol_ = 0U;
                restoredScope_ = scope;
                stageRecoveryError_ = recoverJournal();
            }
        }
    }
    if (configuration_.protectionControl && (!actor || !actor->alive() || !actor->hasProtectionScope())) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
    }
    if ((!actor || !actor->alive()) && !verifyPipeClient(pipe->get(), configuration_)) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
    }

    requestDiagnostics.policyResolved = std::chrono::steady_clock::now();
    auto deadline = boundedLocalAgentDeadline(admitted, configuration_.requestTimeout);
    if (!performServerHandshake(pipe->get(), deadline)) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::InvalidRequest);
    }

    requestDiagnostics.handshaken = std::chrono::steady_clock::now();
    LocalAgentWireBytes requestFrame;
    const WireBytesWiper wipeRequest{requestFrame};
    if (readFrame(pipe->get(), requestFrame, deadline) !=
        IoResult::Success) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
    }
    auto decoded = decodeLocalAgentRequest(requestFrame);
    clearWireBytes(requestFrame);
    const bool versionMismatch = decoded.error == LocalAgentError::ProtocolVersionMismatch && decoded.value.has_value();
    if (!decoded.decoded() && !versionMismatch) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::InvalidRequest);
    }

    const auto command = decoded.value->command;
    const auto pollSlot = command == LocalAgentCommand::TrafficJournal && decoded.value->trafficJournalQuery &&
            decoded.value->trafficJournalQuery->setEnabled == false ? std::nullopt : requestPollSlot(command);
    if (pollSlot) {
        requestDiagnostics.phaseBatch.emplace();
        requestDiagnostics.pollLog = &requestPollLog_[*pollSlot];
        requestDiagnostics.forceDetail = firstProofHasPriority();
    }
    const auto standby = standbyPhase(command);
    const auto* reserveSelection = standby == diagnostics::StandbyPhase::Prepare && decoded.value->sessionSelection
        ? &*decoded.value->sessionSelection : decoded.value->reserveIdentity ? &decoded.value->reserveIdentity->selection : nullptr;
    auto standbyCandidate = standby == diagnostics::StandbyPhase::None ? 0U : standbyCandidateFingerprint(reserveSelection);
    auto standbyProtocol = standbyCandidate ? standbyProtocolCode(stagedProfile_ ? &*stagedProfile_ : nullptr, reserveSelection) : 0U;
    requestDiagnostics.command = static_cast<std::uint64_t>(command);
    requestDiagnostics.decoded = std::chrono::steady_clock::now();
    requestDiagnostics.trace = diagnostics::requestTrace(decoded.value->context.requestId,
        requestDiagnostics.command, requestDiagnostics.started);
    const diagnostics::RequestTraceScope traceScope(requestDiagnostics.trace);
    diagnostics::DiagnosticSpan dispatchSpan(diagnostics::SpanPhase::Dispatch, diagnostics::Event::AgentRequestSpan);
    if (versionMismatch) pendingAcknowledgement_.reset();
    if (!versionMismatch && command == LocalAgentCommand::ConnectOpenVpnLan) {
        lanAcknowledgement.key = decoded.value->context.idempotencyKey;
        lanAcknowledgement.session = configuration_.openVpnLanSession;
    }
    const auto remaining = decoded.value->context.deadlineUnixMilliseconds - unixMilliseconds();
    const auto commandBudget = localAgentCommandBudget(command, configuration_.requestTimeout,
        configuration_.nativeConnectTimeout, configuration_.nativeCleanupTimeout);
    deadline = (std::min)(boundedLocalAgentDeadline(admitted, commandBudget),
        boundedLocalAgentDeadline(std::chrono::steady_clock::now(),
            std::chrono::milliseconds{(std::max)(std::int64_t{0}, remaining)}));
    if (diagnosticMutation(command)) {
        diagnostics::record(diagnostics::Event::ConnectionCommand, {
            {diagnostics::Field::Command, static_cast<std::uint64_t>(command)},
        });
    }
    // A different version with an authenticated, well-formed request header
    // gets an actionable reply. Its unknown payload is never dispatched.
    dispatchSpan.finish();
    diagnostics::DiagnosticSpan handlerSpan(diagnostics::SpanPhase::Handler, diagnostics::Event::AgentRequestSpan);
    const LocalAgentResponseDeadlineScope responseDeadline(deadline);
    const bool callerTrustCurrent = !configuration_.runtimeTrust ||
        (callerTrust && callerTrust->current() && configuration_.runtimeTrust->permits(callerTrust->trust, callerTrust->role, *decoded.value));
    const bool environmentValid = callerTrustCurrent && (!configuration_.validateEnvironmentBeforeRequest || versionMismatch ||
        configuration_.validateEnvironmentBeforeRequest(command));
    const bool includeConnectAuthority = !versionMismatch &&
        (decoded.value->includeConnectAuthority || decoded.value->connectAuthority.has_value());
    const bool explicitStartAuthorityRequest = !versionMismatch && decoded.value->explicitStartAuthorityRequest;
    LocalAgentWireResponse response = versionMismatch
        ? LocalAgentWireResponse{.requestId = decoded.value->context.requestId,
            .error = LocalAgentError::ProtocolVersionMismatch}
        : !callerTrustCurrent ? LocalAgentWireResponse{.requestId = decoded.value->context.requestId,
            .error = LocalAgentError::AuthenticationRequired}
        : !environmentValid || std::chrono::steady_clock::now() >= deadline
        ? LocalAgentWireResponse{.requestId = decoded.value->context.requestId,
            .error = LocalAgentError::Unavailable}
        : handle(std::move(*decoded.value), actor.value_or(AuthenticatedDiagnosticActor{}), capturedProtectionGeneration,
            callerTrust ? &*callerTrust : nullptr);
    if (standby != diagnostics::StandbyPhase::None) {
        if (standbyCandidate == 0U) {
            const auto* observed = standbyResponseSelection(response);
            standbyCandidate = standbyCandidateFingerprint(observed);
            standbyProtocol = standbyProtocolCode(stagedProfile_ ? &*stagedProfile_ : nullptr, observed);
        }
        if (standby == diagnostics::StandbyPhase::Prepare && standbyProtocol != 0U &&
            response.standby && response.standby->succeeded() &&
            standbyCandidate == standbyCandidateFingerprint(standbyResponseSelection(response))) {
            // The bound reserve can outlive a refresh of the staged manifest.
            standbyDiagnosticCandidate_ = standbyCandidate;
            standbyDiagnosticProtocol_ = standbyProtocol;
        }
        if (standbyProtocol == 0U && standbyCandidate == standbyDiagnosticCandidate_)
            standbyProtocol = standbyDiagnosticProtocol_;
        recordStandbyResult(standby, requestDiagnostics.trace, standbyCandidate, standbyProtocol, &response,
            standbyHealthLog_);
    }
    if (command == LocalAgentCommand::ConnectSession && response.error == LocalAgentError::None &&
        response.session && response.session->succeeded() &&
        response.session->state == LocalAgentConnectionState::Connected)
        firstProofPriorityUntil_ = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    if (const auto* proof = healthReadResult(command, response); proof && proof->snapshot &&
        proof->snapshot->engineHealthy && proof->snapshot->nativeAuthenticated && proof->snapshot->rxObserved &&
        !proof->snapshot->hardFailure) firstProofPriorityUntil_ = {};
    handlerSpan.finish();
    diagnostics::DiagnosticSpan acknowledgementSpan(diagnostics::SpanPhase::Ack, diagnostics::Event::AgentRequestSpan);
    if (!pendingAcknowledgement_ || pendingAcknowledgement_->kind != PendingAcknowledgement::Kind::OpenVpnLanOperation)
        lanAcknowledgement.session.reset();
    // A read such as SessionStatus can carry a recovered operation's durable
    // ACK. Keep that mutation classification after the ACK slot is cleared.
    const bool freshResponsePolicy = requestMutatesState(command) || pendingAcknowledgement_.has_value();
    if (pollSlot) {
        requestDiagnostics.forceDetail |= pendingAcknowledgement_.has_value();
        requestDiagnostics.pollOutcome = requestPollOutcome(command, response);
    }
    recordCommandResult(command, response);
    if (configuration_.userScopes && freshResponsePolicy)
        configuration_.userScopes->revalidateRequest();
    if(configuration_.userScopes && (!actor || !configuration_.userScopes->current(*actor))){
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
    }
    // The watermark and its cleanup status share the opt-in extension.
    // Legacy requests keep their former protection reply shape after a Stop.
    if (!includeConnectAuthority && response.protection) {
        response.protection->lastOwnerStop.reset();
        response.protection->ownerStopCleanup = OwnerStopCleanup::None;
    }
    if (!explicitStartAuthorityRequest && response.protection) response.protection->explicitStartAuthority.reset();
    auto responseFrame = encodeLocalAgentResponse(response);
    const IoResult written =
        writeFrame(pipe->get(), responseFrame, deadline);
    clearWireBytes(responseFrame);
    if (written != IoResult::Success) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
    }

    LocalAgentWireBytes acknowledgementFrame;
    if (readFrame(
            pipe->get(), acknowledgementFrame, deadline) !=
        IoResult::Success) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
    }
    const auto acknowledgement =
        decodeResponseAcknowledgement(
            acknowledgementFrame);
    clearWireBytes(acknowledgementFrame);
    if (!acknowledgement.decoded() ||
        *acknowledgement.value != response.requestId) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::InvalidRequest);
    }
    if (configuration_.userScopes && freshResponsePolicy)
        configuration_.userScopes->revalidateRequest();
    if(configuration_.userScopes && (!actor || !configuration_.userScopes->current(*actor))){
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
    }
    if (pendingAcknowledgement_.has_value()) {
        const bool acknowledged =
            pendingAcknowledgement_->kind ==
                PendingAcknowledgement::Kind::StageProfile
            ? configuration_.stageJournal &&
                configuration_.stageJournal->
                        markAcknowledged(
                            pendingAcknowledgement_->
                                idempotencyKey,
                            pendingAcknowledgement_->digest) ==
                    StageProfileJournalError::None
            : pendingAcknowledgement_->kind == PendingAcknowledgement::Kind::OpenVpnLanOperation
            ? configuration_.openVpnLanSession && configuration_.openVpnLanSession->acknowledge(
                pendingAcknowledgement_->idempotencyKey)
            : pendingAcknowledgement_->kind == PendingAcknowledgement::Kind::StandbyOperation
            ? configuration_.session &&
                configuration_.session->standbyOperationAwaitingAcknowledgement(
                    pendingAcknowledgement_->idempotencyKey) &&
                configuration_.session->acknowledgeStandby(
                    pendingAcknowledgement_->idempotencyKey)
            : configuration_.session &&
                configuration_.session->acknowledge(
                    pendingAcknowledgement_->
                        idempotencyKey);
        diagnostics::record(diagnostics::Event::AgentCommandResult, {
            {diagnostics::Field::Command, static_cast<std::uint64_t>(command)},
            {diagnostics::Field::Operation, 1U},
            {diagnostics::Field::Success, acknowledged},
        });
        if (!acknowledged) {
            return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
        }
        const auto awaitingStage = awaitingStageAcknowledgements_.find(configuration_.stageJournal);
        if (pendingAcknowledgement_->kind == PendingAcknowledgement::Kind::StageProfile &&
            awaitingStage != awaitingStageAcknowledgements_.end() &&
            awaitingStage->second.idempotencyKey == pendingAcknowledgement_->idempotencyKey &&
            awaitingStage->second.digest == pendingAcknowledgement_->digest) {
            awaitingStageAcknowledgements_.erase(awaitingStage);
        }
    }
    lanAcknowledgement.acknowledged = true;
    pendingAcknowledgement_.reset();
    auto receipt =
        encodeResponseAcknowledgementReceipt(
            response.requestId);
    if (configuration_.userScopes && freshResponsePolicy)
        configuration_.userScopes->revalidateRequest();
    if(configuration_.userScopes && (!actor || !configuration_.userScopes->current(*actor))){
        clearWireBytes(receipt);
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::Unauthorized);
    }
    const IoResult receiptResult =
        writeFrame(pipe->get(), receipt, deadline);
    clearWireBytes(receipt);
    // DisconnectNamedPipe discards unread bytes, while FlushFileBuffers can
    // wait forever for a stalled client. The client closes its handle after
    // reading this receipt; wait for that close under the SAME deadline.
    std::array<std::uint8_t, 1U> unexpected{};
    const bool receiptDelivered = receiptResult == IoResult::Success &&
        transferExact(pipe->get(), unexpected, false, deadline) == IoResult::PeerClosed;
    if (diagnosticMutation(command)) {
        diagnostics::record(diagnostics::Event::AgentCommandResult, {
            {diagnostics::Field::Command, static_cast<std::uint64_t>(command)},
            {diagnostics::Field::Operation, 2U},
            {diagnostics::Field::Success, receiptDelivered},
        });
    }
    if (!receiptDelivered) {
        return requestDiagnostics.finish(WindowsNamedPipeServerResult::IoFailure);
    }
    return requestDiagnostics.finish(WindowsNamedPipeServerResult::Served);
}

bool WindowsNamedPipeAgentServer::prepareListener()
{
    if (!preparedListener_) {
        if (!publishListener()) return false;
    } else if (!listenerPreparedForAccept_ && configuration_.userScopes) {
        refreshListenerSecurity();
    }
    listenerPreparedForAccept_ = true;
    return true;
}

bool WindowsNamedPipeAgentServer::publishListener()
{
    const auto started = std::chrono::steady_clock::now();
    const bool first = !preparedListener_;
    auto firstSddl = first ? listenerSecuritySddl(configuration_) : std::nullopt;
    auto descriptor = firstSddl ? listenerSecurityDescriptor(*firstSddl) : LocalPointer{};
    if (first && !descriptor) {
        listenerError_ = ERROR_INVALID_SECURITY_DESCR;
        return false;
    }
    auto pipe = createServerPipe(configuration_.pipeName, first, descriptor.get(), listenerError_);
    if (!pipe) return false;
    preparedListener_ = std::make_shared<UniqueHandle>(std::move(*pipe));
    listenerPreparationStarted_ = started;
    listenerPreparedAt_ = std::chrono::steady_clock::now();
    if (firstSddl) listenerSecuritySddl_ = std::move(*firstSddl);
    return true;
}

void WindowsNamedPipeAgentServer::refreshListenerSecurity()
{
    auto sddl = listenerSecuritySddl(configuration_);
    if (!sddl || *sddl == listenerSecuritySddl_) return;
    auto descriptor = listenerSecurityDescriptor(*sddl);
    BOOL present{}, defaulted{};
    PACL dacl{};
    const auto listener = std::static_pointer_cast<UniqueHandle>(preparedListener_);
    if (descriptor && GetSecurityDescriptorDacl(descriptor.get(), &present, &dacl, &defaulted) && present && dacl &&
        SetSecurityInfo(listener->get(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS) {
        listenerSecuritySddl_ = std::move(*sddl);
    }
}

bool WindowsNamedPipeAgentServer::firstProofHasPriority() const noexcept
{ return std::chrono::steady_clock::now() < firstProofPriorityUntil_; }

std::size_t
WindowsNamedPipeAgentServer::stagedProfileCount() const noexcept
{
    return stagedProfile_.has_value() ? 1U : 0U;
}

LocalAgentWireResponse WindowsNamedPipeAgentServer::handle(
    LocalAgentWireRequest request, const AuthenticatedDiagnosticActor& actor,
    const protection::Generation& capturedGeneration, const WindowsAgentCallerCapture* callerTrust)
{
    const WindowsPeriodicObservationScope observation(isWindowsStatusPollCommand(request.command));
    // This check precedes every existing native/protection/update dispatch.
    // No caller role, process fact or trust receipt is taken from the wire.
    if (configuration_.runtimeTrust && (!callerTrust || !callerTrust->current() ||
        !callerTrust->actor.sameOwner(actor) ||
        !configuration_.runtimeTrust->permits(callerTrust->trust, callerTrust->role, request)))
        return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
    LocalAgentWireResponse response{
        .requestId = request.context.requestId,
    };
    pendingAcknowledgement_.reset();
    const std::int64_t now = unixMilliseconds();
    // Native protection admission revalidates under its operation lock. The
    // legacy path and independent cancellation bypass it and refresh here.
    if (configuration_.userScopes && (request.command == LocalAgentCommand::SetDiagnosticsLogging ||
        (requestMutatesState(request.command) &&
            (!configuration_.protectionControl || request.command == LocalAgentCommand::CancelConnect))))
        configuration_.userScopes->revalidateRequest();
    if(configuration_.userScopes && !configuration_.userScopes->current(actor)){
        response.error=LocalAgentError::AuthenticationRequired;return response;
    }
    const auto horizon = localAgentCommandHorizon(request.command,
        configuration_.maximumDeadlineHorizon).count();
    if (request.context.deadlineUnixMilliseconds <= now ||
        horizon <= 0 ||
        request.context.deadlineUnixMilliseconds - now >
            horizon) {
        response.error = LocalAgentError::InvalidRequest;
        recordStageProfileFailure(request.command, response.error, StageProfileFailure::Deadline);
        return response;
    }

    if (configuration_.openVpnLanCommandsOnly && request.command != LocalAgentCommand::Capabilities &&
        !isLanCommand(request.command)) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (configuration_.cancelCommandsOnly && request.command != LocalAgentCommand::CancelConnect) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (configuration_.ownerReleaseCommandsOnly && request.command != LocalAgentCommand::ProtectionStatus &&
        request.command != LocalAgentCommand::ReleaseOwnedProtection) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (configuration_.protectionModeCommandsOnly && request.command != LocalAgentCommand::Capabilities &&
        request.command != LocalAgentCommand::ReconnectProtectionStatus &&
        request.command != LocalAgentCommand::SetProtectionMode) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (request.command == LocalAgentCommand::ReconnectProtectionStatus) {
        if (!configuration_.protectionControl || !request.reconnectEpoch) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.protection = configuration_.protectionControl->reconnectStatus(actor, *request.reconnectEpoch);
        return response;
    }
    if (configuration_.ownerReleaseCommandsOnly && request.command == LocalAgentCommand::ProtectionStatus) {
        if (!configuration_.protectionControl) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.protection = configuration_.protectionControl->ownerReleaseStatus(actor);
        return response;
    }
    if (configuration_.protectionCommandsOnly && request.command != LocalAgentCommand::Capabilities &&
        request.command != LocalAgentCommand::ProtectionStatus &&
        request.command != LocalAgentCommand::ReleaseOwnedProtection &&
        !(request.command == LocalAgentCommand::SetProtectionMode && request.protectionMutation &&
          request.protectionMutation->mode == protection::ProtectionMode::NoBlocking)) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (request.command == LocalAgentCommand::CancelConnect) {
        // serveOne already held and verified the native process token, image,
        // SID, current policy and handshake. The shared gate adds the exact
        // admitted Connect actor/key without waiting for its coordinator lock.
        response.error = configuration_.cancelCommandsOnly && configuration_.connectCancellation
            ? configuration_.connectCancellation->cancel(actor, request.context.idempotencyKey)
            : LocalAgentError::CapabilityUnavailable;
        return response;
    }
    // A stale client can retain warm capabilities across a service upgrade.
    // Refuse before optional readiness hooks, inline policy binding and
    // coordinator admission; these can all touch machine-wide native state.
    if (configuration_.session && !configuration_.session->warmStandbyEnabled() &&
        (request.command == LocalAgentCommand::PrepareStandby ||
            request.command == LocalAgentCommand::PromoteStandby)) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (request.command >= LocalAgentCommand::DiagnosticCapabilities && request.command <= LocalAgentCommand::DiagnosticTunnelRoute) {
        // Missing capability does not call old health/route or touch session,
        // journals, ACKs, split policies or the authenticated LAN lane.
        if (!configuration_.connectionDiagnostics) { response.error = LocalAgentError::CapabilityUnavailable; return response; }
        const auto dispatch=[&]{return dispatchConnectionDiagnosticRequest(request, actor, configuration_.connectionDiagnostics.get());};
        return configuration_.userScopes && configuration_.protectionControl
            ? configuration_.protectionControl->handle(actor,request,capturedGeneration,dispatch) : dispatch();
    }
    if(request.command==LocalAgentCommand::UpdatePrepare) {
        if(!configuration_.updatePrepare || !request.updatePrepare){response.error=LocalAgentError::CapabilityUnavailable;return response;}
        const auto dispatch=[&]{const auto result=configuration_.updatePrepare->prepare(actor,*request.updatePrepare);
            if(result.prepared && configuration_.sealUpdateUserPolicy &&
                !configuration_.sealUpdateUserPolicy(actor,request.updatePrepare->operationId)){
                response.error=LocalAgentError::Rejected;return response;
            }
            response.error=result.error;if(result.prepared)response.updatePrepare=result;return response;};
        return configuration_.userScopes && configuration_.protectionControl
            ? configuration_.protectionControl->handle(actor,request,capturedGeneration,dispatch) : dispatch();
    }
    if (request.command == LocalAgentCommand::TrafficJournal) {
        if (!request.trafficJournalQuery || !actor.authenticated() || !actor.alive()) {
            response.error = LocalAgentError::AuthenticationRequired;
            return response;
        }
        if (!configuration_.trafficJournal) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.trafficJournal = configuration_.trafficJournal->query(*request.trafficJournalQuery,
            {actor.principalKey(), actor.authorizationEpoch()});
        if (!response.trafficJournal) response.error = LocalAgentError::AuthenticationRequired;
        return response;
    }
    if (request.command == LocalAgentCommand::SetDiagnosticsLogging) {
        // The switch touches the agent's own log only: no session or tunnel
        // ownership is involved, but the caller must be an admitted user.
        if ((!request.diagnosticsLogging && !request.eraseDiagnosticLog) ||
            !actor.authenticated() || !actor.alive()) {
            response.error = LocalAgentError::AuthenticationRequired;
        } else if (request.eraseDiagnosticLog) {
            if (!configuration_.eraseDiagnosticLog) response.error = LocalAgentError::CapabilityUnavailable;
            else if (!configuration_.eraseDiagnosticLog()) response.error = LocalAgentError::Unavailable;
            else response.diagnosticsLogging = diagnostics::status().active;
        } else if (!configuration_.setDiagnosticsLogging) {
            response.error = LocalAgentError::CapabilityUnavailable;
        } else if (!configuration_.setDiagnosticsLogging(*request.diagnosticsLogging)) {
            response.error = LocalAgentError::Unavailable;
        } else {
            response.diagnosticsLogging = request.diagnosticsLogging;
        }
        return response;
    }
    // Cleanup/read commands must reach owner admission without update-store I/O.
    const auto c=request.command;
    const bool readOrCleanup=c==LocalAgentCommand::Capabilities || c==LocalAgentCommand::EncryptionIdentity ||
        c==LocalAgentCommand::EgressProofCapabilities || c==LocalAgentCommand::SplitTunnelCapabilities ||
        c==LocalAgentCommand::LiveRoutingRulesCapabilities ||
        c==LocalAgentCommand::LiveApplicationPolicyCapabilities ||
        c==LocalAgentCommand::ApplicationSplitTunnelCapabilities || c==LocalAgentCommand::EgressHealth || c==LocalAgentCommand::StandbyHealthProof ||
        c==LocalAgentCommand::SessionStatus || c==LocalAgentCommand::SessionHealth || c==LocalAgentCommand::CounterHealth ||
        c==LocalAgentCommand::ExtensionCapabilities || c==LocalAgentCommand::StandbyHealth ||
        c==LocalAgentCommand::ProtectionStatus || c==LocalAgentCommand::DiagnosticCapabilities ||
        c==LocalAgentCommand::PollConnectionDiagnostic || c==LocalAgentCommand::CancelConnectionDiagnostic ||
        c==LocalAgentCommand::DisconnectSession || c==LocalAgentCommand::ReleaseProtection ||
        c==LocalAgentCommand::DisconnectOpenVpnLan || c==LocalAgentCommand::ReleaseOpenVpnLanProtection ||
        c==LocalAgentCommand::OpenVpnLanStatus || c==LocalAgentCommand::ReleaseOwnedProtection || c==LocalAgentCommand::DropStandby ||
        (c==LocalAgentCommand::SetProtectionMode && request.protectionMutation &&
         request.protectionMutation->mode == protection::ProtectionMode::NoBlocking);
    if(!readOrCleanup && configuration_.updateAllowsMachineMutation &&
        !configuration_.updateAllowsMachineMutation()) {
        response.error=LocalAgentError::CapabilityUnavailable;return response;
    }
    const bool inverseAvailable = configuration_.enableInverseSplitTunnel && configuration_.applyInverseSplitPolicy &&
        configuration_.splitTunnelPolicy && configuration_.protectionControl;
    if (request.command == LocalAgentCommand::LiveRoutingRulesCapabilities) {
        response.liveRoutingRulesCapabilities = inverseAvailable && configuration_.enableLiveRoutingRules;
        return response;
    }
    bool inverseReady = inverseAvailable;
    if (inverseReady && configuration_.inverseSplitTunnelReady) {
        try { inverseReady = configuration_.inverseSplitTunnelReady(); }
        catch (...) { inverseReady = false; }
    }
    if (request.command == LocalAgentCommand::SplitTunnelCapabilities) {
        response.inverseSplitTunnelCapabilities = inverseReady;
        return response;
    }
    const bool applicationsAvailable = configuration_.enableApplicationSplitTunnel && configuration_.applyInverseSplitPolicy &&
        configuration_.splitTunnelPolicy && configuration_.protectionControl;
    if (request.command == LocalAgentCommand::LiveApplicationPolicyCapabilities) {
        bool ready = applicationsAvailable && configuration_.enableLiveApplicationPolicy;
        if (ready && configuration_.liveApplicationPolicyReady) {
            try { ready = configuration_.liveApplicationPolicyReady(); }
            catch (...) { ready = false; }
        }
        response.liveApplicationPolicyCapabilities = ready;
        return response;
    }
    bool applicationsReady = applicationsAvailable && static_cast<bool>(configuration_.applicationSplitTunnelReady);
    if (applicationsReady) {
        try { applicationsReady = configuration_.applicationSplitTunnelReady(); }
        catch (...) { applicationsReady = false; }
    }
    const auto applicationProtocolAvailable = [&](const std::string_view protocol) {
        const auto* descriptor = findProtocolDescriptor(protocol);
        if (!descriptor) return false;
        switch (descriptor->engine) {
        case ProtocolEngineKind::WireGuard: return configuration_.enableWireGuardApplicationSplitTunnel;
        case ProtocolEngineKind::AmneziaWireGuard: return configuration_.enableAmneziaWireGuardApplicationSplitTunnel;
        case ProtocolEngineKind::Hysteria2: return configuration_.enableHysteria2Capture;
        default: return applicationSplitTunnelProtocolSupported(protocol);
        }
    };
    if (request.command == LocalAgentCommand::ApplicationSplitTunnelCapabilities) {
        response.applicationSplitTunnelCapabilities = applicationsReady;
        if (request.includeApplicationSplitTunnelProtocols) {
            auto& protocols = response.applicationSplitTunnelProtocols.emplace();
            if (applicationsAvailable) {
                for (const auto& protocol : configuration_.capabilities.supportedProtocols) {
                    if (applicationProtocolAvailable(protocol)) protocols.push_back(protocol);
                }
            }
        }
        return response;
    }
    if (request.command == LocalAgentCommand::PrepareStandby &&
        (configuration_.enableLiveRoutingRules || configuration_.enableLiveApplicationPolicy) &&
        configuration_.splitTunnelPolicy && request.splitTunnelPolicy &&
        configuration_.splitTunnelPolicy->ownedBy(actor.principalKey(), actor.authorizationEpoch())) {
        const auto current = configuration_.splitTunnelPolicy->snapshot();
        auto requested = *request.splitTunnelPolicy;
        // A queued Prepare can carry the last acknowledged selectors. Only
        // the connection owner may prepare the current projection.
        if (configuration_.enableLiveRoutingRules) {
            requested.routingRulesEnabled = current.routingRulesEnabled;
            requested.routingFinal = current.routingFinal;
            requested.routingRules = current.routingRules;
        }
        if (configuration_.enableLiveApplicationPolicy && current.applicationsMode != SplitTunnelMode::Off)
            requested.executables = current.executables;
        if (requested == current) request.splitTunnelPolicy = current;
    }
    const bool hasApplications = request.splitTunnelPolicy && request.splitTunnelPolicy->applicationsMode != SplitTunnelMode::Off;
    // Readiness can be false solely because Stop still owes cleanup. Explicit
    // staging and primary Connect must reach the coordinator to break that
    // cycle; native readiness is checked again after admitted activation.
    if (hasApplications && !applicationsAvailable) {
        response.error = LocalAgentError::CapabilityUnavailable;
        recordWindowsSplitPolicyResult(request.command, 100U, response.error);
        return response;
    }
    if (request.splitTunnelPolicy && (request.splitTunnelPolicy->mode == SplitTunnelMode::Include ||
            !request.splitTunnelPolicy->domains.empty()) && !inverseAvailable) {
        response.error = LocalAgentError::CapabilityUnavailable;
        recordWindowsSplitPolicyResult(request.command, 101U, response.error);
        return response;
    }
    if (request.command == LocalAgentCommand::PrepareStandby && request.sessionSelection && stagedProfile_ &&
        request.sessionSelection->profileId == stagedProfile_->profileId &&
        request.sessionSelection->deviceId == stagedProfile_->deviceId &&
        request.sessionSelection->manifestVersion < stagedProfile_->manifestVersion) {
        // Settle old Prepare receipts through normal owner admission. Their
        // obsolete split policy must never be rebound to the live primary.
        const auto rejectSupersededPrepare = [&] { return handleLegacy(request); };
        return configuration_.protectionControl
            ? configuration_.protectionControl->handle(actor, request, capturedGeneration, rejectSupersededPrepare)
            : rejectSupersededPrepare();
    }
    const bool hasRoutingRules = request.splitTunnelPolicy && request.splitTunnelPolicy->routingRulesEnabled;
    std::optional<ProtocolEngineKind> routingRulesEngine;
    if (request.splitTunnelPolicy && (request.splitTunnelPolicy->mode == SplitTunnelMode::Include ||
            !request.splitTunnelPolicy->domains.empty() || hasApplications || hasRoutingRules) &&
        (request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::PrepareStandby)) {
        const auto& selected = request.sessionSelection;
        if (!selected || !stagedProfile_ || stagedProfile_->profileId != selected->profileId ||
            stagedProfile_->deviceId != selected->deviceId || stagedProfile_->manifestVersion != selected->manifestVersion) {
            response.error = LocalAgentError::CapabilityUnavailable;
            recordWindowsSplitPolicyResult(request.command, 102U, response.error);
            return response;
        }
        const auto candidate = std::ranges::find(stagedProfile_->candidates, selected->candidateId, &AgentProfileCandidate::id);
        if (hasApplications && candidate != stagedProfile_->candidates.end() && candidate->protocol == "amneziawg" &&
            !configuration_.enableAmneziaWireGuardApplicationSplitTunnel) {
            response.error = LocalAgentError::ApplicationSplitAmneziaWireGuardUnsupported;
            recordWindowsSplitPolicyResult(request.command, 103U, response.error);
            return response;
        }
        // Rules mode is honoured only by engines that route by destination;
        // another engine would silently carry everything through the entry.
        const auto* descriptor = candidate == stagedProfile_->candidates.end() ? nullptr : findProtocolDescriptor(candidate->protocol);
        if (descriptor && hasRoutingRules)
            routingRulesEngine = windowsConnectionRoutingRulesEngine(*descriptor, hasApplications, configuration_.enableHysteria2Capture);
        if (!descriptor || (hasApplications && !applicationProtocolAvailable(candidate->protocol)) ||
            (hasRoutingRules && !routingRulesEngine) ||
            (!hasRoutingRules && !hasApplications && !inverseSplitTunnelProtocolSupported(candidate->protocol))) {
            response.error = LocalAgentError::CapabilityUnavailable;
            recordWindowsSplitPolicyResult(request.command, 103U, response.error);
            return response;
        }
    }
    const bool nativeRoutingRules = routingRulesEngine == ProtocolEngineKind::WireGuard ||
        routingRulesEngine == ProtocolEngineKind::AmneziaWireGuard;
    if (nativeRoutingRules && !windowsWireGuardRoutingRuleNetworksSupported(*request.splitTunnelPolicy)) {
        response.error = LocalAgentError::RoutingRuleNetworkUnsupported;
        recordWindowsSplitPolicyResult(request.command, 118U, response.error);
        return response;
    }
    if (nativeRoutingRules && (!configuration_.protectionControl || !configuration_.prepareRoutingRules)) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    const auto applyInversePolicy = [&](const SplitTunnelPolicy& policy, const bool explicitUpdate) {
        if (!configuration_.applyInverseSplitPolicy) return LocalAgentError::CapabilityUnavailable;
        if (!isValidSplitTunnelPolicy(policy)) {
            recordWindowsSplitPolicyResult(request.command, 115U, LocalAgentError::InvalidRequest);
            return LocalAgentError::InvalidRequest;
        }
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope()) {
            recordWindowsSplitPolicyResult(request.command, 116U, LocalAgentError::AuthenticationRequired);
            return LocalAgentError::AuthenticationRequired;
        }
        try { return configuration_.applyInverseSplitPolicy(actor, policy, explicitUpdate); }
        catch (...) {
            recordWindowsSplitPolicyResult(request.command, 114U, LocalAgentError::Unavailable);
            return LocalAgentError::Unavailable;
        }
    };
    if (configuration_.protectionControl) {
        bool dispatched = false;
        auto protectedResponse = configuration_.protectionControl->handle(actor, request, capturedGeneration,
            [&] {
                dispatched = true;
                const bool cancellable = request.command == LocalAgentCommand::ConnectSession &&
                    configuration_.connectCancellation;
                if (cancellable && !configuration_.connectCancellation->begin(actor, request.context.idempotencyKey)) {
                    recordWindowsSplitPolicyResult(request.command, 104U);
                    return LocalAgentWireResponse{.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
                }
                const auto finish = std::shared_ptr<void>(nullptr, [&, key = request.context.idempotencyKey](void*) {
                    if (cancellable) configuration_.connectCancellation->finish(key);
                });
                if (request.command == LocalAgentCommand::SetSplitTunnelPolicy) {
                    if (configuration_.splitTunnelPolicy &&
                        configuration_.splitTunnelPolicy->snapshot().applicationsMode != SplitTunnelMode::Off &&
                        !request.applicationPolicyUpdate) {
                        recordWindowsSplitPolicyResult(request.command, 105U);
                        return LocalAgentWireResponse{.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
                    }
                    if ((!inverseAvailable && !applicationsAvailable) || !request.splitTunnelPolicy ||
                        (request.splitTunnelPolicy->mode == SplitTunnelMode::Exclude &&
                            request.splitTunnelPolicy->domains.empty() && !hasApplications && !request.applicationPolicyUpdate)) {
                        recordWindowsSplitPolicyResult(request.command, 106U, LocalAgentError::CapabilityUnavailable);
                        return LocalAgentWireResponse{.requestId = request.context.requestId,
                            .error = LocalAgentError::CapabilityUnavailable};
                    }
                    const auto applied = applyInversePolicy(*request.splitTunnelPolicy, true);
                    if (applied != LocalAgentError::None) {
                        recordWindowsSplitPolicyResult(request.command, 107U, applied);
                        return LocalAgentWireResponse{.requestId = request.context.requestId, .error = applied};
                    }
                    if (!configuration_.splitTunnelPolicy->matchesConnection(*request.splitTunnelPolicy,
                            actor.principalKey(), actor.authorizationEpoch()) &&
                        !configuration_.splitTunnelPolicy->bindConnection(*request.splitTunnelPolicy,
                            actor.principalKey(), actor.authorizationEpoch())) {
                        recordWindowsSplitPolicyResult(request.command, 108U);
                        return LocalAgentWireResponse{.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
                    }
                    recordWindowsSplitPolicyResult(request.command, 120U, LocalAgentError::None);
                    return LocalAgentWireResponse{.requestId = request.context.requestId};
                }
                if (request.command == LocalAgentCommand::ConnectSession && configuration_.applyInverseSplitPolicy) {
                    const auto applied = applyInversePolicy(
                        request.splitTunnelPolicy.value_or(SplitTunnelPolicy{}), false);
                    if (applied != LocalAgentError::None) {
                        recordWindowsSplitPolicyResult(request.command, 109U, applied);
                        return LocalAgentWireResponse{.requestId = request.context.requestId, .error = applied};
                    }
                }
                if (request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::PrepareStandby) {
                    if (hasApplications) {
                        try { applicationsReady = configuration_.applicationSplitTunnelReady && configuration_.applicationSplitTunnelReady(); }
                        catch (...) { applicationsReady = false; }
                        if (!applicationsReady) {
                            recordWindowsSplitPolicyResult(request.command, 112U, LocalAgentError::CapabilityUnavailable);
                            return LocalAgentWireResponse{.requestId = request.context.requestId, .error = LocalAgentError::CapabilityUnavailable};
                        }
                    }
                    if (request.splitTunnelPolicy && (request.splitTunnelPolicy->mode == SplitTunnelMode::Include ||
                            !request.splitTunnelPolicy->domains.empty())) {
                        try { inverseReady = !configuration_.inverseSplitTunnelReady || configuration_.inverseSplitTunnelReady(); }
                        catch (...) { inverseReady = false; }
                        if (!inverseReady) {
                            recordWindowsSplitPolicyResult(request.command, 113U, LocalAgentError::CapabilityUnavailable);
                            return LocalAgentWireResponse{.requestId = request.context.requestId, .error = LocalAgentError::CapabilityUnavailable};
                        }
                    }
                }
                const auto policy = bindWindowsConnectionSplitPolicy(request, actor, configuration_.splitTunnelPolicy.get());
                if (policy != LocalAgentError::None) {
                    recordWindowsSplitPolicyResult(request.command, 110U, policy);
                    recordStageProfileFailure(request.command, policy, StageProfileFailure::SplitPolicy);
                    return LocalAgentWireResponse{.requestId = request.context.requestId, .error = policy};
                }
                if (routingRulesEngine && configuration_.prepareRoutingRules &&
                    !configuration_.prepareRoutingRules(*request.splitTunnelPolicy, *routingRulesEngine,
                        request.command == LocalAgentCommand::PrepareStandby)) {
                    recordWindowsSplitPolicyResult(request.command, 117U, LocalAgentError::CapabilityUnavailable);
                    return LocalAgentWireResponse{.requestId = request.context.requestId,
                        .error = LocalAgentError::CapabilityUnavailable};
                }
                if (request.command == LocalAgentCommand::ConnectSession && !hasRoutingRules &&
                    configuration_.enableLiveRoutingRules && configuration_.prepareRoutingRules &&
                    !configuration_.prepareRoutingRules({}, ProtocolEngineKind::XrayReality, false)) {
                    return LocalAgentWireResponse{.requestId = request.context.requestId,
                        .error = LocalAgentError::RoutingRulesApplyFailed};
                }
                auto result = handleLegacy(request);
                if (nativeRoutingRules && request.command == LocalAgentCommand::ConnectSession &&
                    effectiveResponseError(result) != LocalAgentError::None && configuration_.abandonRoutingRulesDns)
                    configuration_.abandonRoutingRulesDns();
                return result;
            });
        if (!dispatched) {
            recordWindowsSplitPolicyResult(request.command, 111U, effectiveResponseError(protectedResponse));
            recordStageProfileFailure(request.command, effectiveResponseError(protectedResponse), StageProfileFailure::ProtectionAdmission);
        }
        if (request.command == LocalAgentCommand::ConnectOpenVpnLan &&
            protectedResponse.error != LocalAgentError::None && pendingAcknowledgement_ &&
            pendingAcknowledgement_->kind == PendingAcknowledgement::Kind::OpenVpnLanOperation) {
            // The coordinator declined the durable LAN attachment after the
            // native operation. ACK must never accept that provisional leg.
            configuration_.openVpnLanSession->abandon(pendingAcknowledgement_->idempotencyKey);
            pendingAcknowledgement_.reset();
        }
        return protectedResponse;
    }
    if (request.command >= LocalAgentCommand::ProtectionStatus && request.command != LocalAgentCommand::StageLocalKeys) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    // A service without the serialized ownership coordinator cannot accept
    // inline routing authority. Legacy fixtures/servers may still use Off.
    if ((request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::PrepareStandby) &&
        request.splitTunnelPolicy.value_or(SplitTunnelPolicy{}).mode != SplitTunnelMode::Off) {
        response.error = LocalAgentError::CapabilityUnavailable; return response;
    }
    const auto policy = bindWindowsConnectionSplitPolicy(request, actor, configuration_.splitTunnelPolicy.get());
    if (policy != LocalAgentError::None) {
        response.error = policy;
        recordStageProfileFailure(request.command, policy, StageProfileFailure::SplitPolicy);
        return response;
    }
    return handleLegacy(request);
}

LocalAgentWireResponse WindowsNamedPipeAgentServer::handleLegacy(LocalAgentWireRequest& request)
{
    LocalAgentWireResponse response{.requestId = request.context.requestId};
    if (stageRecoveryError_ == LocalAgentSessionError::ClockUntrusted &&
        (request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::PrepareStandby))
        stageRecoveryError_ = recoverJournal();
    if (stageRecoveryError_ != LocalAgentSessionError::None &&
        (request.command == LocalAgentCommand::ConnectSession ||
            request.command == LocalAgentCommand::PrepareStandby)) {
        // A damaged, locked or disabled optional profile is not authority to
        // tear down a committed tunnel or prevent status/API/cleanup commands.
        if (request.command == LocalAgentCommand::ConnectSession)
            response.session = LocalAgentSessionResult{.sessionError = stageRecoveryError_};
        else
            response.standby = LocalAgentStandbyResult{.sessionError = stageRecoveryError_};
        return response;
    }
    if (isLanCommand(request.command)) {
        if (!configuration_.openVpnLanSession) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
        const auto& key = request.context.idempotencyKey;
        if (request.command == LocalAgentCommand::OpenVpnLanStatus) {
            response.openVpnLanStatus = configuration_.openVpnLanSession->status();
        } else {
            const auto operation = request.command == LocalAgentCommand::ConnectOpenVpnLan
                ? OpenVpnLanOperation::Connect : request.command == LocalAgentCommand::DisconnectOpenVpnLan
                ? OpenVpnLanOperation::Disconnect : OpenVpnLanOperation::ReleaseProtection;
            if (!isValidOpenVpnLanIdempotencyKey(operation, key) ||
                (operation == OpenVpnLanOperation::Connect && (!request.openVpnLanConnect ||
                    !isValidOpenVpnLanConnectRequest(*request.openVpnLanConnect)))) {
                response.error = LocalAgentError::InvalidRequest;
                return response;
            }
            if (operation == OpenVpnLanOperation::Connect)
                response.openVpnLanStatus = configuration_.openVpnLanSession->connect(std::move(*request.openVpnLanConnect), key);
            else if (operation == OpenVpnLanOperation::Disconnect)
                response.openVpnLanStatus = configuration_.openVpnLanSession->disconnect(key);
            else response.openVpnLanStatus = configuration_.openVpnLanSession->releaseProtection(key);
            if (response.openVpnLanStatus->error == LocalAgentError::None &&
                (operation != OpenVpnLanOperation::Connect || response.openVpnLanStatus->connected)) {
                pendingAcknowledgement_ = PendingAcknowledgement{
                    .kind = PendingAcknowledgement::Kind::OpenVpnLanOperation, .idempotencyKey = key};
            }
        }
        if (!isValidOpenVpnLanStatus(*response.openVpnLanStatus)) {
            if (request.command == LocalAgentCommand::ConnectOpenVpnLan) configuration_.openVpnLanSession->abandon(key);
            response.openVpnLanStatus.reset();
            pendingAcknowledgement_.reset();
            response.error = LocalAgentError::Rejected;
        }
        return response;
    }

    if (request.command == LocalAgentCommand::EgressProofCapabilities) {
        response.egressProofCapabilities = configuration_.capabilities.healthCommandAvailable &&
            static_cast<bool>(configuration_.session);
        return response;
    }
    if (request.command == LocalAgentCommand::Capabilities) {
        response.capabilities = configuration_.capabilities;
        const auto sample = sampleProfileValidityCapabilities(*configuration_.validityClock);
        response.capabilities->profileBootId = sample.has_value()
            ? std::optional<std::string>{sample->profileBootId} : std::nullopt;
        response.capabilities->profileBootElapsedMilliseconds = sample.has_value()
            ? std::optional<std::uint64_t>{sample->profileBootElapsedMilliseconds} : std::nullopt;
        return response;
    }
    if (request.command ==
        LocalAgentCommand::EncryptionIdentity) {
        if (!identityMaterial()) {
            response.error = LocalAgentError::Unavailable;
            return response;
        }
        response.encryptionIdentity = identityMaterial()->identity;
        return response;
    }
    if (request.command ==
        LocalAgentCommand::SessionStatus) {
        if (!configuration_.capabilities.
                 sessionCommandsAvailable ||
            !configuration_.session) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
        const auto status = configuration_.session->status();
        response.session = sessionResult(status);
        if (status.recoveredOperationIdempotencyKey) {
            // The authenticated ACK is for this recovered/disconnected
            // snapshot, not permission to ACK an unrelated live operation.
            // Losing the response or ACK leaves the journal barrier intact.
            pendingAcknowledgement_ = PendingAcknowledgement{
                .kind = PendingAcknowledgement::Kind::SessionOperation,
                .idempotencyKey = *status.recoveredOperationIdempotencyKey,
            };
        }
        return response;
    }
    if (request.command ==
        LocalAgentCommand::SessionHealth) {
        if (!configuration_.capabilities.
                 healthCommandAvailable ||
            !configuration_.session) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.health =
            configuration_.session->health();
        return response;
    }
    if (request.command ==
        LocalAgentCommand::CounterHealth || request.command == LocalAgentCommand::EgressHealth) {
        if (!configuration_.capabilities.
                 healthCommandAvailable ||
            !configuration_.session) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.counterHealth =
            configuration_.session->health();
        response.includeEgressProof = request.command == LocalAgentCommand::EgressHealth;
        response.includeNameRulesDnsState = request.includeNameRulesDnsState;
        if (request.includeNameRulesDnsState && response.counterHealth->snapshot && configuration_.nameRulesDnsState) {
            response.counterHealth->snapshot->nameRulesDnsState = configuration_.nameRulesDnsState();
        }
        return response;
    }
    if (request.command ==
        LocalAgentCommand::ExtensionCapabilities) {
        response.extensionCapabilities =
            configuration_.session
            ? configuration_.session->extensionCapabilities()
            : LocalAgentStandbyCapabilities{};
        return response;
    }
    if (request.command == LocalAgentCommand::StandbyHealth || request.command == LocalAgentCommand::StandbyHealthProof) {
        if (!configuration_.session) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.standbyHealth =
            configuration_.session->standbyHealth(request.reserveIdentity);
        response.includeEgressProof = request.command == LocalAgentCommand::StandbyHealthProof;
        response.standbyProofDetails = request.standbyProofDetails;
        return response;
    }
    if (request.command == LocalAgentCommand::PrepareStandby) {
        if (!configuration_.session ||
            !request.sessionSelection.has_value() ||
            !isValidWindowsWireGuardSessionSelection(
                *request.sessionSelection)) {
            response.error = configuration_.session
                ? LocalAgentError::InvalidRequest
                : LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.standby =
            configuration_.session->prepareStandby(
                *request.sessionSelection,
                request.context.idempotencyKey);
        if (response.standby->error == LocalAgentError::None &&
            configuration_.session->
                standbyOperationAwaitingAcknowledgement(
                    request.context.idempotencyKey)) {
            pendingAcknowledgement_ = PendingAcknowledgement{
                .kind =
                    PendingAcknowledgement::Kind::StandbyOperation,
                .idempotencyKey =
                    std::move(request.context.idempotencyKey),
            };
        }
        return response;
    }
    if (request.command == LocalAgentCommand::PromoteStandby) {
        if (!configuration_.session ||
            !request.activeIdentity.has_value() ||
            !request.reserveIdentity.has_value() ||
            !isValidLocalAgentTunnelIdentity(
                *request.activeIdentity, true) ||
            !isValidLocalAgentTunnelIdentity(
                *request.reserveIdentity, true) ||
            !isCompatibleLocalAgentPromotionIdentityPair(
                *request.activeIdentity,
                *request.reserveIdentity)) {
            response.error = configuration_.session
                ? LocalAgentError::InvalidRequest
                : LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.promotion =
            configuration_.session->promoteStandby(
                *request.activeIdentity,
                *request.reserveIdentity,
                request.context.idempotencyKey);
        if (response.promotion->error == LocalAgentError::None &&
            configuration_.session->
                standbyOperationAwaitingAcknowledgement(
                    request.context.idempotencyKey)) {
            pendingAcknowledgement_ = PendingAcknowledgement{
                .kind =
                    PendingAcknowledgement::Kind::StandbyOperation,
                .idempotencyKey =
                    std::move(request.context.idempotencyKey),
            };
        }
        return response;
    }
    if (request.command == LocalAgentCommand::DropStandby) {
        if (!configuration_.session ||
            !request.reserveIdentity.has_value() ||
            !isValidLocalAgentTunnelIdentity(
                *request.reserveIdentity, false)) {
            response.error = configuration_.session
                ? LocalAgentError::InvalidRequest
                : LocalAgentError::CapabilityUnavailable;
            return response;
        }
        response.standby =
            configuration_.session->dropStandby(
                *request.reserveIdentity,
                request.context.idempotencyKey);
        if (response.standby->error == LocalAgentError::None &&
            configuration_.session->
                standbyOperationAwaitingAcknowledgement(
                    request.context.idempotencyKey)) {
            pendingAcknowledgement_ = PendingAcknowledgement{
                .kind =
                    PendingAcknowledgement::Kind::StandbyOperation,
                .idempotencyKey =
                    std::move(request.context.idempotencyKey),
            };
        }
        return response;
    }
    if (request.command == LocalAgentCommand::SetSplitTunnelPolicy) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (request.command == LocalAgentCommand::GetTunnelRoute) {
        if (!configuration_.capabilities.sessionCommandsAvailable || !configuration_.session) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
        auto route = configuration_.session->tunnelRoute();
        response.error = route.error;
        response.tunnelRoute = std::move(route.route);
        return response;
    }
    if (request.command ==
        LocalAgentCommand::ConnectSession) {
        if (!configuration_.capabilities.
                 sessionCommandsAvailable ||
            !configuration_.session) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
        if (!request.sessionSelection.has_value() ||
            !isValidWindowsWireGuardSessionSelection(
                *request.sessionSelection) ||
            !isValidWindowsWireGuardSessionIdempotencyKey(
                WindowsWireGuardSessionOperation::Connect,
                request.context.idempotencyKey)) {
            response.error = LocalAgentError::InvalidRequest;
            return response;
        }
        setSessionOperationResponse(
            response,
            *configuration_.session,
            configuration_.session->connect(
                *request.sessionSelection,
                request.context.idempotencyKey));
        if (configuration_.session->
                operationAwaitingAcknowledgement(
                    request.context.idempotencyKey)) {
            pendingAcknowledgement_ =
                PendingAcknowledgement{
                    .kind = PendingAcknowledgement::Kind::
                        SessionOperation,
                    .idempotencyKey =
                        std::move(
                            request.context.idempotencyKey),
                };
        }
        return response;
    }
    if (request.command ==
        LocalAgentCommand::DisconnectSession) {
        if (!configuration_.capabilities.
                 sessionCommandsAvailable ||
            !configuration_.session) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
        if (!isValidWindowsWireGuardSessionIdempotencyKey(
                WindowsWireGuardSessionOperation::Disconnect,
                request.context.idempotencyKey)) {
            response.error = LocalAgentError::InvalidRequest;
            return response;
        }
        setSessionOperationResponse(
            response,
            *configuration_.session,
            configuration_.session->disconnect(
                request.context.idempotencyKey));
        if (configuration_.session->
                operationAwaitingAcknowledgement(
                    request.context.idempotencyKey)) {
            pendingAcknowledgement_ =
                PendingAcknowledgement{
                    .kind = PendingAcknowledgement::Kind::
                        SessionOperation,
                    .idempotencyKey =
                        std::move(
                            request.context.idempotencyKey),
                };
        }
        return response;
    }
    if (request.command == LocalAgentCommand::ReleaseProtection) {
        if (!configuration_.capabilities.sessionCommandsAvailable ||
            !configuration_.session) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
        if (!isValidWindowsWireGuardSessionIdempotencyKey(
                WindowsWireGuardSessionOperation::ReleaseProtection,
                request.context.idempotencyKey)) {
            response.error = LocalAgentError::InvalidRequest;
            return response;
        }
        setSessionOperationResponse(response, *configuration_.session,
            configuration_.session->releaseProtection(request.context.idempotencyKey));
        if (configuration_.session->operationAwaitingAcknowledgement(
                request.context.idempotencyKey)) {
            pendingAcknowledgement_ = PendingAcknowledgement{
                .kind = PendingAcknowledgement::Kind::SessionOperation,
                .idempotencyKey = std::move(request.context.idempotencyKey),
            };
        }
        return response;
    }
    StageProfileFailureScope stageFailure{request.command, response};
    if (!request.stageProfile.has_value()) {
        response.error = LocalAgentError::InvalidRequest;
        return response;
    }

    StageProfileRequest& stage = *request.stageProfile;
    if ((request.command == LocalAgentCommand::StageLocalKeys) != stage.localKeySource.has_value() ||
        (stage.localKeySource && (!configuration_.userScopes || !isValidLocalKeyStage(stage)))) {
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    }
    if (request.context.idempotencyKey !=
        stageProfileIdempotencyKey(stage)) {
        stageFailure.failure = StageProfileFailure::IdempotencyKey;
        response.error = LocalAgentError::InvalidRequest;
        return response;
    }
    for (const AgentProfileCandidate& candidate :
         stage.candidates) {
        if (!supportsProtocol(
                configuration_.capabilities,
                candidate.protocol)) {
            response.error =
                LocalAgentError::CapabilityUnavailable;
            return response;
        }
    }

    auto digest = stageProfilePayloadDigest(stage);
    if (!digest.has_value()) {
        stageFailure.failure = StageProfileFailure::Digest;
        response.error = LocalAgentError::Rejected;
        return response;
    }
    if (!configuration_.stageJournal) {
        stageFailure.failure = StageProfileFailure::JournalUnavailable;
        response.error = LocalAgentError::Rejected;
        return response;
    }
    auto durableStage = configuration_.stageJournal->load();
    if (configuration_.session && (stage.localKeySource ||
            (durableStage.loaded() && durableStage.record->request.localKeySource)) &&
        !configuration_.session->canReplaceLocalSourceStage()) {
        // An exact live own roster can extend only its bounded lease. It
        // cannot replace admission, revision, routes or the durable stage.
        stageFailure.failure = StageProfileFailure::LocalSourceLease;
        response.error = configuration_.session->renewOwnLocalNetworkLease(stage).error;
        return response;
    }
    if (!stage.localKeySource && durableStage.loaded() && durableStage.record->legacyRetired &&
        (!stage.validity.has_value() ||
            stage.manifestVersion <= durableStage.record->request.manifestVersion)) {
        response.error = LocalAgentError::ProfileExpired;
        return response;
    }
    const bool sameStage = durableStage.loaded() &&
        durableStage.record->request.profileId == stage.profileId &&
        durableStage.record->request.deviceId == stage.deviceId &&
        durableStage.record->request.manifestVersion == stage.manifestVersion &&
        durableStage.record->request.localKeySource == stage.localKeySource;
    if (sameStage) {
        if (!sameStageProfileAuthority(durableStage.record->request, stage)) {
            stageFailure.failure = StageProfileFailure::CurrentAuthority;
            response.error = LocalAgentError::InvalidRequest;
            return response;
        }
        stage.operatorEgressProbe = durableStage.record->request.operatorEgressProbe;
        digest = durableStage.record->payloadDigest;
    }
    // A local selection preserves the last subscription's accepted boot and
    // clock authority. Restaging that exact subscription restores its lease;
    // it must not be interpreted as a newly issued signed document.
    StageProfileJournalLoad managedFloor;
    const StageProfileJournalRecord* validityRecord = sameStage ? &*durableStage.record : nullptr;
    if (!stage.localKeySource && durableStage.loaded() && durableStage.record->request.localKeySource) {
        managedFloor = configuration_.stageJournal->loadManagedFloor();
        if (!managedFloor.loaded() && managedFloor.error != StageProfileJournalError::NotFound) {
            stageFailure.failure = StageProfileFailure::ManagedFloorLoad;
            stageFailure.detail = static_cast<std::uint64_t>(managedFloor.error);
            response.error = LocalAgentError::Rejected;
            return response;
        }
        if (managedFloor.loaded() && managedFloor.record->request.profileId == stage.profileId &&
            managedFloor.record->request.deviceId == stage.deviceId &&
            managedFloor.record->request.manifestVersion == stage.manifestVersion) {
            if (!sameStageProfileAuthority(managedFloor.record->request, stage)) {
                stageFailure.failure = StageProfileFailure::ManagedAuthority;
                response.error = LocalAgentError::InvalidRequest;
                return response;
            }
            stage.operatorEgressProbe = managedFloor.record->request.operatorEgressProbe;
            digest = managedFloor.record->payloadDigest;
            validityRecord = &*managedFloor.record;
        }
    }
    if (sameStage && durableStage.record->validityFailure == LocalAgentSessionError::ClockUntrusted)
        (void)revalidateRecoveredClock(*durableStage.record);
    if (validityRecord && validityRecord->validityFailure != LocalAgentSessionError::None) {
        stageFailure.failure = StageProfileFailure::StoredValidity;
        stageFailure.detail = static_cast<std::uint64_t>(validityRecord->validityFailure);
        response.error = localAgentStageValidityError(validityRecord->validityFailure);
        return response;
    }
    const auto rejectValidity = [&](const LocalAgentSessionError failure) {
        stageFailure.failure = StageProfileFailure::ValidityAdmission;
        stageFailure.detail = static_cast<std::uint64_t>(failure);
        response.error = localAgentStageValidityError(failure);
        if (validityRecord &&
            (failure == LocalAgentSessionError::ProfileExpired ||
                failure == LocalAgentSessionError::ClockUntrusted)) {
            const LocalAgentSessionSelection selected{
                .profileId = stage.profileId,
                .deviceId = stage.deviceId,
                .manifestVersion = stage.manifestVersion,
            };
            if (configuration_.stageJournal->invalidateValidity(selected, failure) !=
                StageProfileJournalError::None) {
                stageFailure.failure = StageProfileFailure::InvalidateValidity;
                response.error = LocalAgentError::Rejected;
            }
        }
    };
    if (validityRecord && stage.validity.has_value() &&
        !validityRecord->validityAnchor.has_value()) {
        rejectValidity(LocalAgentSessionError::ClockUntrusted);
        return response;
    }
    auto candidateLease = sameStage
        ? validityLease_ : ProfileValidityLease(configuration_.validityClock);
    const auto anchored = validityRecord && validityRecord->validityAnchor.has_value()
        ? candidateLease.restore(stage.validity, *validityRecord->validityAnchor,
            validityRecord->validityAcceptancePolicy)
        : candidateLease.begin(stage.validity);
    const auto admitted = anchored != LocalAgentSessionError::None
        ? anchored : candidateLease.checkNewConnection();
    if (admitted != LocalAgentSessionError::None) {
        if (sameStage) {
            validityLease_ = std::move(candidateLease);
        }
        rejectValidity(admitted);
        return response;
    }
    const auto existing = idempotency_.find(
        request.context.idempotencyKey);
    if (existing != idempotency_.end()) {
        // Cached success for an older version is not a receipt for the
        // current durable stage, and must never replace its live ACK barrier.
        if (!sameStage) {
            if (!durableStage.loaded() || (!stage.localKeySource && !durableStage.record->request.localKeySource)) {
                stageFailure.failure = StageProfileFailure::ObsoleteReceipt;
                response.error = LocalAgentError::Rejected;
                return response;
            }
            idempotency_.erase(existing);
        }
        else {
        if (existing->second.digest == *digest &&
            existing->second.result == LocalAgentError::None && stage.validity.has_value()) {
            const auto checkpoint = candidateLease.checkpoint();
            const LocalAgentSessionSelection selected{
                .profileId = stage.profileId,
                .deviceId = stage.deviceId,
                .manifestVersion = stage.manifestVersion,
            };
            if (!checkpoint.has_value() ||
                configuration_.stageJournal->checkpointValidity(selected, *checkpoint) !=
                    StageProfileJournalError::None) {
                // A sharing/storage failure is not evidence that the signed
                // clock became invalid, and must not poison its next replay.
                stageFailure.failure = StageProfileFailure::ReplayCheckpoint;
                response.error = LocalAgentError::Rejected;
                return response;
            }
        }
        validityLease_ = std::move(candidateLease);
        stageFailure.failure = existing->second.digest == *digest
            ? StageProfileFailure::ReplayResult : StageProfileFailure::ReplayDigest;
        response.error = existing->second.digest == *digest
            ? existing->second.result
            : LocalAgentError::InvalidRequest;
        if (response.error == LocalAgentError::None) {
            pendingAcknowledgement_ =
                PendingAcknowledgement{
                    .kind =
                        PendingAcknowledgement::Kind::
                            StageProfile,
                    .idempotencyKey =
                        request.context.idempotencyKey,
                    .digest = *digest,
                };
            if (durableStage.record->phase != StageProfileJournalPhase::Acknowledged) {
                awaitingStageAcknowledgements_.insert_or_assign(
                    configuration_.stageJournal, *pendingAcknowledgement_);
            }
        }
        return response;
        }
    }

    if (!decryptStage(stage)) {
        stageFailure.failure = StageProfileFailure::Decryption;
        response.error = LocalAgentError::Rejected;
        return response;
    }
    const auto afterDecryption = candidateLease.checkNewConnection();
    if (afterDecryption != LocalAgentSessionError::None) {
        rejectValidity(afterDecryption);
        return response;
    }

    const auto awaitingStage = awaitingStageAcknowledgements_.find(configuration_.stageJournal);
    const bool maySupersedeUnacknowledged =
        awaitingStage == awaitingStageAcknowledgements_.end() || (durableStage.loaded() &&
            (awaitingStage->second.idempotencyKey != durableStage.record->idempotencyKey ||
                awaitingStage->second.digest != durableStage.record->payloadDigest));
    const auto prepared = configuration_.stageJournal->prepare(
            request.context.idempotencyKey,
            *digest,
            stage,
            maySupersedeUnacknowledged);
    if (prepared != StageProfileJournalError::None) {
        stageFailure.failure = StageProfileFailure::JournalPrepare;
        stageFailure.detail = static_cast<std::uint64_t>(prepared);
        response.error = LocalAgentError::Rejected;
        return response;
    }

    const auto abandonPrepared = [&] {
        if (configuration_.stageJournal->abandon(
                request.context.idempotencyKey, *digest, response.error) !=
            StageProfileJournalError::None) {
            stageFailure.failure = StageProfileFailure::Abandon;
            response.error = LocalAgentError::Rejected;
        }
    };
    response.error = LocalAgentError::None;
    if (configuration_.stageJournal->markApplied(
            request.context.idempotencyKey,
            *digest,
            response.error) != StageProfileJournalError::None) {
        stageFailure.failure = StageProfileFailure::MarkApplied;
        response.error = LocalAgentError::Rejected;
        abandonPrepared();
        return response;
    }
    if (stage.validity.has_value()) {
        const LocalAgentSessionSelection selected{
            .profileId = stage.profileId,
            .deviceId = stage.deviceId,
            .manifestVersion = stage.manifestVersion,
        };
        auto result = candidateLease.checkNewConnection();
        const auto checkpoint = candidateLease.checkpoint();
        if (result == LocalAgentSessionError::None &&
            (!checkpoint.has_value() ||
                configuration_.stageJournal->checkpointValidity(selected, *checkpoint) !=
                    StageProfileJournalError::None)) {
            result = LocalAgentSessionError::JournalFailure;
        }
        if (result != LocalAgentSessionError::None) {
            stageFailure.failure = StageProfileFailure::PostApplyValidity;
            stageFailure.detail = static_cast<std::uint64_t>(result);
            response.error = localAgentStageValidityError(result);
            abandonPrepared();
            if ((result == LocalAgentSessionError::ClockUntrusted || result == LocalAgentSessionError::ProfileExpired) &&
                configuration_.stageJournal->invalidateValidity(selected, result) !=
                StageProfileJournalError::None) {
                stageFailure.failure = StageProfileFailure::PostApplyInvalidate;
                response.error = LocalAgentError::Rejected;
            }
            return response;
        }
    }
    if (configuration_.session) configuration_.session->stagedProfileChanged();
    stagedProfile_.emplace(std::move(stage));
    stageRecoveryError_ = LocalAgentSessionError::None;
    validityLease_ = std::move(candidateLease);
    diagnostics::record(diagnostics::Event::ProfileStaged, {
        {diagnostics::Field::ManifestVersion, stagedProfile_->manifestVersion},
        {diagnostics::Field::Epoch, stagedProfile_->validity ? stagedProfile_->validity->epoch : 0U},
        {diagnostics::Field::Success, 1U},
    });
    idempotency_.emplace(
        request.context.idempotencyKey,
        IdempotencyRecord{
            .digest = *digest,
            .result = response.error,
        });
    pendingAcknowledgement_ =
        PendingAcknowledgement{
            .kind =
                PendingAcknowledgement::Kind::StageProfile,
            .idempotencyKey =
                std::move(request.context.idempotencyKey),
            .digest = *digest,
        };
    awaitingStageAcknowledgements_.insert_or_assign(
        configuration_.stageJournal, *pendingAcknowledgement_);
    return response;
}

bool WindowsNamedPipeAgentServer::decryptStage(
    const StageProfileRequest& request) const
{
    if (!identityMaterial() || (request.localKeySource && !isValidLocalKeyStage(request))) {
        return false;
    }
    std::vector<profile::SecretBytes>
        decryptedConfigurations;
    decryptedConfigurations.reserve(request.candidates.size());
    for (const AgentProfileCandidate& candidate :
         request.candidates) {
        if (configuration_.credentialAdmissionAvailable &&
            !configuration_.credentialAdmissionAvailable(candidate)) return false;
        auto opened = openCredentialEnvelope(
            *identityMaterial(),
            credentialEnvelopeContext(request, candidate),
            candidate.encryptedConfiguration);
        if (!opened.opened()) {
            return false;
        }
        auto validated = !request.localKeySource && configuration_.enableWireGuardApplicationSplitTunnel
            ? validateProtocolConfiguration(candidate, *opened.plaintext, WireGuardReservedPolicy::Allow)
            : validateProtocolConfiguration(candidate, *opened.plaintext);
        if (!validated.validated()) {
            return false;
        }
        // Own-network authority stays subject to its stricter consent/roster
        // policy. Ordinary saved servers carry exactly the two default routes
        // and cannot acquire that authority through a local source marker.
        if (request.localKeySource && validated.wireGuard &&
            !isValidLocalWireGuardConfiguration(*validated.wireGuard) &&
            !isValidSavedWireGuardConfiguration(*validated.wireGuard))
            return false;
        if (request.localKeySource && validated.amneziaWireGuard &&
            !isValidSavedWireGuardConfiguration(validated.amneziaWireGuard->wireGuard))
            return false;
        if (validated.wireGuard && validated.wireGuard->ownLocalNetwork && !request.localKeySource)
            return false;
        decryptedConfigurations.push_back(
            std::move(*opened.plaintext));
    }
    return true;
}

bool WindowsNamedPipeAgentServer::revalidateRecoveredClock(StageProfileJournalRecord& record) noexcept
{
    try {
        if (!configuration_.stageJournal || record.legacyRetired ||
            record.phase != StageProfileJournalPhase::Acknowledged || record.result != LocalAgentError::None ||
            record.validityFailure != LocalAgentSessionError::ClockUntrusted ||
            !record.request.validity || !record.validityAnchor || record.validityAcceptancePolicy) return false;
        auto candidate = validityLease_;
        if (candidate.revalidateClockFailure(record.request.validity, *record.validityAnchor) != LocalAgentSessionError::None ||
            candidate.checkNewConnection() != LocalAgentSessionError::None) return false;
        const auto checkpoint = candidate.checkpoint();
        if (!checkpoint) return false;
        const LocalAgentSessionSelection selection{.profileId = record.request.profileId,
            .deviceId = record.request.deviceId, .manifestVersion = record.request.manifestVersion};
        if (configuration_.stageJournal->revalidateClockFailure(selection, *checkpoint) != StageProfileJournalError::None)
            return false;
        record.validityAnchor = checkpoint;
        record.validityFailure = LocalAgentSessionError::None;
        validityLease_ = std::move(candidate);
        return true;
    } catch (...) { return false; }
}

LocalAgentSessionError WindowsNamedPipeAgentServer::recoverJournal() noexcept
{
    try {
    if (!configuration_.stageJournal) {
        return LocalAgentSessionError::None;
    }
    auto loaded = configuration_.stageJournal->load();
    if (loaded.error == StageProfileJournalError::NotFound) {
        return LocalAgentSessionError::None;
    }
    if (!loaded.loaded()) {
        return LocalAgentSessionError::JournalFailure;
    }
    auto& record = *loaded.record;
    if (record.legacyRetired) {
        // Upgrade keeps the old digest/version as a floor, not as staged
        // credentials. Session/network recovery is independent and runs first.
        // Preserve the established renewal signal: an already activated
        // device needs a fresh profile, not a new identity or activation.
        return LocalAgentSessionError::ProfileExpired;
    }
    if (record.validityFailure == LocalAgentSessionError::ClockUntrusted)
        (void)revalidateRecoveredClock(record);
    if (record.validityFailure != LocalAgentSessionError::None) {
        return record.validityFailure;
    }
    ProfileValidityLease recoveredLease(configuration_.validityClock);
    if (record.request.validity.has_value()) {
        const auto anchored = record.validityAnchor.has_value()
            ? recoveredLease.restore(record.request.validity, *record.validityAnchor, record.validityAcceptancePolicy)
            : LocalAgentSessionError::ClockUntrusted;
        const auto admitted = anchored != LocalAgentSessionError::None
            ? anchored : recoveredLease.checkNewConnection();
        if (admitted != LocalAgentSessionError::None) {
            // An obsolete stage must remain a rollback floor, but must not
            // decrypt credentials or prevent a fresh higher-version stage.
            const LocalAgentSessionSelection selected{
                .profileId = record.request.profileId,
                .deviceId = record.request.deviceId,
                .manifestVersion = record.request.manifestVersion,
            };
            if (configuration_.stageJournal->invalidateValidity(selected, admitted) !=
                StageProfileJournalError::None) {
                return LocalAgentSessionError::JournalFailure;
            }
            return admitted;
        }
    }
    for (const AgentProfileCandidate& candidate :
         record.request.candidates) {
        if (!supportsProtocol(
                configuration_.capabilities,
                candidate.protocol)) {
            return LocalAgentSessionError::UnsupportedProtocol;
        }
    }
    if (record.result != LocalAgentError::None &&
        record.phase != StageProfileJournalPhase::Prepared) {
        return LocalAgentSessionError::ProfileNotApplied;
    }
    if (!decryptStage(record.request)) {
        return LocalAgentSessionError::DecryptionFailure;
    }
    const auto decryptedValidity = recoveredLease.checkNewConnection();
    if (decryptedValidity != LocalAgentSessionError::None) return decryptedValidity;
    if (record.request.validity.has_value()) {
        const auto checkpoint = recoveredLease.checkpoint();
        const LocalAgentSessionSelection selected{
            .profileId = record.request.profileId,
            .deviceId = record.request.deviceId,
            .manifestVersion = record.request.manifestVersion,
        };
        if (!checkpoint.has_value() ||
            configuration_.stageJournal->checkpointValidity(selected, *checkpoint) !=
                StageProfileJournalError::None) {
            return LocalAgentSessionError::JournalFailure;
        }
    }
    const bool wasPrepared = record.phase == StageProfileJournalPhase::Prepared;
    if (wasPrepared || (record.request.validity && !record.validityAcceptancePolicy &&
        record.result == LocalAgentError::None)) {
        // Recovering an older accepted same-boot record has just passed the
        // strict proof, exact payload, decryption and checkpoint checks above.
        // Its idempotent apply adopts the bounded local policy atomically.
        if (configuration_.stageJournal->markApplied(
                record.idempotencyKey,
                record.payloadDigest,
                LocalAgentError::None) !=
            StageProfileJournalError::None) {
            return LocalAgentSessionError::JournalFailure;
        }
        if (wasPrepared) record.phase = StageProfileJournalPhase::Applied;
        record.result = LocalAgentError::None;
    }
    idempotency_.emplace(
        record.idempotencyKey,
        IdempotencyRecord{
            .digest = record.payloadDigest,
            .result = record.result,
        });
    stagedProfile_.emplace(std::move(record.request));
    validityLease_ = std::move(recoveredLease);
    return LocalAgentSessionError::None;
    } catch (...) {
        // Journal implementations and native storage may throw on transient
        // sharing violations. Never make a profile failure a pipe outage.
        return LocalAgentSessionError::JournalFailure;
    }
}

bool detail::isInstalledWindowsAgentPipe(const std::wstring_view name, const std::wstring_view serverSid) noexcept
{
    constexpr std::wstring_view primary = LR"(\\.\pipe\Devour.VpnAgent.v1)";
    if (serverSid != L"S-1-5-18" || !name.starts_with(primary)) return false;
    const auto suffix = name.substr(primary.size());
    return suffix.empty() || suffix == L"-lan" || suffix == L"-protection" ||
        suffix == L"-protection-mode" || suffix == L"-cancel";
}

bool detail::windowsAgentPipeBindFailed(const std::uint32_t serviceState, const std::uint32_t win32Exit,
    const std::uint32_t serviceExit) noexcept
{
    return serviceState == SERVICE_STOPPED && win32Exit == ERROR_SERVICE_SPECIFIC_ERROR &&
        serviceExit == windowsBootstrapServiceExit(WindowsBootstrapReason::Pipe);
}

bool isValidLocalPipeName(
    const std::wstring& pipeName) noexcept
{
    if (pipeName.size() <= PipePrefix.size() ||
        pipeName.size() > MaximumPipeNameCharacters ||
        !std::wstring_view(pipeName).starts_with(PipePrefix)) {
        return false;
    }
    const std::wstring_view suffix(pipeName.data() + PipePrefix.size());
    return std::ranges::all_of(
        suffix,
        [](const wchar_t character) {
            return (character >= L'a' && character <= L'z') ||
                (character >= L'A' && character <= L'Z') ||
                (character >= L'0' && character <= L'9') ||
                character == L'.' || character == L'_' ||
                character == L'-';
        });
}

} // namespace devour::agent

#endif
