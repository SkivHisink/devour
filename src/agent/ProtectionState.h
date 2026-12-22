#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace devour::agent::protection {

using Digest32 = std::array<std::uint8_t, 32>;
using SessionId = std::array<std::uint8_t, 16>;

inline constexpr std::uint32_t ProtectionJournalSchema = 3U;
inline constexpr std::uint32_t LegacyProtectionJournalSchema = 2U;
inline constexpr std::size_t MaxProtectionEffects = 8U;
inline constexpr std::size_t MaxProtectionReceipts = 16U;
inline constexpr std::uint32_t PauseDurationShortSeconds = 300U;
inline constexpr std::uint32_t PauseDurationMediumSeconds = 900U;
inline constexpr std::uint32_t PauseDurationLongSeconds = 3600U;
inline constexpr std::uint64_t NormalUnreadyWindowMilliseconds = 45'000U;
inline constexpr std::uint64_t RecoveryAttemptMilliseconds = 120'000U;
inline constexpr std::uint64_t CrashWindowMilliseconds = 600'000U;
inline constexpr std::uint8_t SafeModeFailureThreshold = 3U;
inline constexpr std::uint64_t SafeModeRetryMilliseconds = 29'000U;
// Owner replacement intent uses this receipt marker for schema 3 compatibility.
// Normal additionally requires its one finite recoveryDeadlineElapsedMs window;
// only Strict may retain blocking without an automatic deadline.
inline constexpr std::uint64_t RetainedReconnectDeadline = UINT64_MAX;
// A completed terminal release keeps its request identity across service
// restart. It never grants blocking authority and is cleared by a new Start.
inline constexpr std::uint64_t ReleasedReconnectDeadline = UINT64_MAX - 1U;
// Schema-3 service-boundary markers. These are not retry deadlines.
inline constexpr std::uint64_t AutomaticRestoreAttemptDeadline = UINT64_MAX - 2U;
inline constexpr std::uint64_t OrderlyServiceStopDeadline = UINT64_MAX - 3U;
// The latest explicit owner Stop is a durable revocation watermark, not a
// cleanup receipt or deadline. Automatic cleanup and new Starts preserve it.
inline constexpr std::uint64_t ExplicitOwnerStopDeadline = UINT64_MAX - 4U;
// Monotonic anti-replay floor for authenticated installer session handoffs.
// The latest captured generation must survive ordinary receipt pressure.
inline constexpr std::uint64_t ReplacementSessionConsumedDeadline = UINT64_MAX - 5U;
inline constexpr std::uint64_t StartupRestoreRetiredDeadline = UINT64_MAX - 6U;
inline constexpr std::uint64_t StartupSelectionContinuityDeadline = UINT64_MAX - 7U;

enum class ProtectionMode : std::uint8_t {
    LegacyProtected = 1,
    Normal = 2,
    Strict = 3,
    NoBlocking = 4,
};

enum class ProtectionPhase : std::uint8_t {
    IdleOpen = 1,
    ConnectingProtected = 2,
    OnlineProtected = 3,
    DisconnectedProtected = 4,
    PausePreparing = 5,
    PausedOpen = 6,
    ResumePreparing = 7,
    RecoveryProtected = 8,
    SafeModeProtected = 9,
    ReleasePreparing = 10,
};

enum class ProtectionCommandKind : std::uint8_t {
    Status = 1,
    Acquire = 2,
    Reattach = 3,
    SetMode = 4,
    Pause = 5,
    Resume = 6,
    Release = 7,
    RecoveryTick = 8,
    StartupObserved = 9,
    PersistenceCommitted = 10,
    PersistenceFailed = 11,
    NativeStageApplied = 12,
    NativeStageFailed = 13,
    ConnectIntent = 14,
    ObserveConnection = 15,
    DisconnectProtected = 16,
};

enum class ProtectionReleaseReason : std::uint8_t {
    ExplicitOwnerRelease = 1,
    NormalDisconnect = 2,
    NormalPause = 3,
    NormalExpiredPause = 4,
    AdministrativeRecovery = 5,
    FailedConnectTerminal = 6,
    StartupRecovery = 7,
    ServiceStop = 8,
    ProfileExpired = 9,
    ClockUntrusted = 10,
    RollbackDowngrade = 11,
    Uninstall = 12,
};

enum class ProtectionError : std::uint8_t {
    None = 0,
    Unavailable = 1,
    Unauthorized = 2,
    MachineBusy = 3,
    StaleGeneration = 4,
    IdempotencyConflict = 5,
    InvalidDuration = 6,
    StrictPauseUnavailable = 7,
    ClockUntrusted = 8,
    ProfileExpired = 9,
    CleanupRequired = 10,
    DurableWriteRequired = 11,
    NativeStageMismatch = 12,
    RecoveryRequired = 13,
    SafeModeActive = 14,
    CodecInvalid = 15,
    Overflow = 16,
};

enum class EffectKind : std::uint8_t {
    PersistJournal = 1,
    ArmAndObserveBlock = 2,
    StopAllAndProveClean = 3,
    ReleaseOwnedGuard = 4,
    ResumeStagedSelection = 5,
    PublishStatus = 6,
};

enum class StageKind : std::uint8_t {
    None = 0,
    Persist = 1,
    ArmBlock = 2,
    Cleanup = 3,
    ReleaseGuard = 4,
    ResumeSelection = 5,
    Publish = 6,
};

struct PrincipalIdentity {
    Digest32 principalDigest{};
    Digest32 logonDigest{};
    std::uint64_t authorizationEpoch{0U};

    [[nodiscard]] bool operator==(const PrincipalIdentity&) const noexcept = default;
};

struct RequestActor {
    PrincipalIdentity identity{};
    Digest32 processOwnerKey{};
    bool authenticated{false};
};

struct Generation {
    SessionId machineSessionId{};
    std::uint64_t value{0U};

    [[nodiscard]] bool operator==(const Generation&) const noexcept = default;
};

struct ClockSample {
    Digest32 bootIdDigest{};
    std::uint64_t bootElapsedMs{0U};
    std::uint64_t wallUnixSeconds{0U};
    bool trusted{false};

    [[nodiscard]] bool operator==(const ClockSample&) const noexcept = default;
};

struct IdempotencyKey {
    Digest32 keyDigest{};
    Digest32 requestDigest{};

    [[nodiscard]] bool operator==(const IdempotencyKey&) const noexcept = default;
};

struct SelectionReference {
    Digest32 stagedSelectionDigest{};
    Digest32 profileValidityAnchorDigest{};
    Digest32 lanSelectionDigest{};
    bool stagedSelectionPresent{false};
    bool profileValidityAnchorPresent{false};
    bool lanSelectionPresent{false};
    bool lanRequested{false};
    bool originalValidityProofPreserved{false};

    [[nodiscard]] bool operator==(const SelectionReference&) const noexcept = default;
};

struct ConnectionReadinessEvidence {
    bool engineAccepted{false};
    bool nativeHandshakeFresh{false};
    bool peerRxObserved{false};
    bool peerRxRequired{true};
    // The session could not be read right now (its lock was busy). This is
    // not evidence of an unready path; it is never journaled.
    bool unknown{false};
};

struct PauseLease {
    std::uint32_t durationSeconds{0U};
    ClockSample issued{};
    std::uint64_t deadlineElapsedMs{0U};
    SelectionReference resumeSelection{};
};

struct CrashWindow {
    std::uint64_t windowStartElapsedMs{0U};
    std::uint8_t incompleteRiskyStarts{0U};
    bool markerOpen{false};
};

struct ProtectionCapabilities {
    bool status{false};
    bool mode{false};
    bool normalPause{false};
    bool strictPause{false};
    bool ownerReattach{false};
    bool guardedEngineAvailable{false};
    std::array<std::uint32_t, 3> pauseSeconds{
        PauseDurationShortSeconds,
        PauseDurationMediumSeconds,
        PauseDurationLongSeconds,
    };
};

struct IdempotencyReceipt {
    IdempotencyKey idempotency{};
    Generation generation{};
    ProtectionCommandKind command{ProtectionCommandKind::Status};
    ProtectionError result{ProtectionError::None};
    std::uint64_t deadlineElapsedMs{0U};
    Digest32 responseDigest{};
    bool completed{false};
};

struct StageReceipt {
    StageKind stage{StageKind::None};
    Generation generation{};
    Digest32 stageDigest{};
    ProtectionError result{ProtectionError::None};
    bool durableCommitted{false};
    bool nativeApplied{false};
};

struct PendingTransition {
    ProtectionCommandKind command{ProtectionCommandKind::Status};
    ProtectionPhase targetPhase{ProtectionPhase::IdleOpen};
    StageKind waitingFor{StageKind::None};
    IdempotencyKey idempotency{};
    std::uint32_t requestedPauseSeconds{0U};
    ProtectionReleaseReason releaseReason{ProtectionReleaseReason::ExplicitOwnerRelease};
};

struct JournalRecord {
    std::uint32_t schema{ProtectionJournalSchema};
    ProtectionMode mode{ProtectionMode::NoBlocking};
    ProtectionPhase phase{ProtectionPhase::IdleOpen};
    PrincipalIdentity owner{};
    Generation generation{};
    std::uint64_t generationFloor{0U};
    ProtectionCapabilities capabilities{};
    ClockSample clockAnchor{};
    std::optional<std::uint64_t> recoveryDeadlineElapsedMs;
    std::optional<PauseLease> pause;
    std::optional<SelectionReference> resumeSelection;
    CrashWindow crash{};
    // Explicit legacy AWG ownership until the C8 managed-engine contract.
    bool legacyUnmanagedSession{false};
    std::array<IdempotencyReceipt, MaxProtectionReceipts> idempotencyReceipts{};
    std::uint8_t idempotencyReceiptCount{0U};
    std::array<StageReceipt, MaxProtectionReceipts> stageReceipts{};
    std::uint8_t stageReceiptCount{0U};
    std::optional<StageReceipt> pendingStage;
    std::optional<PendingTransition> pendingTransition;
    ProtectionError lastError{ProtectionError::None};
    // Schema 2's Normal value was an implicit default. Only a new explicit
    // choice can opt back into Normal blocking after migration.
    bool modeExplicitlyChosen{false};
};

[[nodiscard]] bool protectionHasAutomaticRestoreAttempt(const JournalRecord&) noexcept;
[[nodiscard]] bool protectionHasOrderlyServiceStop(const JournalRecord&) noexcept;
[[nodiscard]] bool protectionReceiptCarriesServiceBoundary(const JournalRecord&, const IdempotencyReceipt&) noexcept;
[[nodiscard]] bool protectionReceiptCarriesLatestReplacementConsumed(const JournalRecord&, const IdempotencyReceipt&) noexcept;

struct PersistenceAcknowledgement {
    Generation expected{};
    StageKind stage{StageKind::Persist};
    Digest32 recordDigest{};
    bool committed{false};
    ProtectionError error{ProtectionError::None};
};

struct NativeStageAcknowledgement {
    Generation expected{};
    StageKind stage{StageKind::None};
    Digest32 stageDigest{};
    bool applied{false};
    ProtectionError error{ProtectionError::None};
    ClockSample observedClock{};
};

struct ProtectionCommand {
    ProtectionCommandKind kind{ProtectionCommandKind::Status};
    RequestActor actor{};
    Generation expected{};
    IdempotencyKey idempotency{};
    ProtectionMode requestedMode{ProtectionMode::NoBlocking};
    std::uint32_t pauseSeconds{0U};
    ProtectionReleaseReason releaseReason{ProtectionReleaseReason::ExplicitOwnerRelease};
    SelectionReference selection{};
    ConnectionReadinessEvidence readiness{};
    std::optional<PersistenceAcknowledgement> persistenceAck;
    std::optional<NativeStageAcknowledgement> nativeAck;
};

struct Effect {
    std::uint8_t order{0U};
    EffectKind kind{EffectKind::PersistJournal};
    StageKind stage{StageKind::Persist};
    Generation expected{};
    Digest32 effectDigest{};
    ProtectionReleaseReason reason{ProtectionReleaseReason::ExplicitOwnerRelease};
};

struct Decision {
    JournalRecord record{};
    std::array<Effect, MaxProtectionEffects> effects{};
    std::uint8_t effectCount{0U};
    ProtectionError error{ProtectionError::None};
    bool duplicateAccepted{false};
    bool publishable{false};
};

[[nodiscard]] bool isZeroDigest(const Digest32&) noexcept;
[[nodiscard]] bool isZeroSessionId(const SessionId&) noexcept;
[[nodiscard]] bool validPauseDuration(std::uint32_t seconds) noexcept;
[[nodiscard]] ProtectionMode effectiveProtectionMode(const JournalRecord&) noexcept;
[[nodiscard]] bool validProtectionJournalRecord(const JournalRecord&) noexcept;
[[nodiscard]] bool retainsReconnectProtection(const JournalRecord&) noexcept;
void recordInterruptedProtectionStart(JournalRecord&, const ClockSample&) noexcept;
// Request identity outlives the bounded duplicate-response cache. Every
// insertion path must retain the newest command-39 retained/released epoch.
[[nodiscard]] bool protectionReceiptCarriesLatestRequestEpoch(const JournalRecord&, const IdempotencyReceipt&) noexcept;
[[nodiscard]] bool protectionReceiptIsExplicitOwnerStopMarker(const IdempotencyReceipt&) noexcept;
[[nodiscard]] std::optional<Generation> lastExplicitOwnerStopGeneration(const JournalRecord&) noexcept;
[[nodiscard]] bool protectionReceiptCarriesLatestOwnerStop(const JournalRecord&, const IdempotencyReceipt&) noexcept;
[[nodiscard]] bool retainExplicitOwnerStopMarker(JournalRecord&) noexcept;
[[nodiscard]] bool protectionReceiptIsAutomaticReattachParent(const IdempotencyReceipt&) noexcept;
[[nodiscard]] bool protectionReceiptCarriesAutomaticReattachParent(const JournalRecord&, const IdempotencyReceipt&) noexcept;
[[nodiscard]] bool retainProtectionReceipt(JournalRecord&, const IdempotencyReceipt&) noexcept;
[[nodiscard]] bool normalReconnectWindowValid(const JournalRecord&, const ClockSample&) noexcept;
[[nodiscard]] Decision reduceProtection(
    const JournalRecord& current,
    const ProtectionCommand& command,
    const ClockSample& serviceClock) noexcept;

} // namespace devour::agent::protection
