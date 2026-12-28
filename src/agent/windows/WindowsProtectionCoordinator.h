#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtectionControl.h"
#include "agent/windows/WindowsProtectionStateStore.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <vector>
#include <mutex>
#include <memory>
#include <optional>
#include <string>

namespace devour::agent {

// A negative leaf normally lands before opening. Of this 400 ms opening bound,
// reserve 50 ms for scheduling/native entry; the leaf may wait at most 350 ms.
// The 1500 ms Stop response budget retains another 1100 ms after opening.
inline constexpr std::chrono::milliseconds WindowsProtectionNegativePublicationBudget{400};
inline constexpr auto WindowsProtectionNegativePublicationWaitBudget =
    WindowsProtectionNegativePublicationBudget - std::chrono::milliseconds{50};
// One total drain budget, not one per queued job. It leaves more than 13 s of
// the MSI's 15 s stop guard for the remaining ordered service teardown.
inline constexpr std::chrono::milliseconds WindowsProtectionPublicationShutdownBudget{1500};

enum class WindowsProtectionObservedState : std::uint8_t {
    Unknown = 0,
    CleanOpen = 1,
    OwnedGuarded = 2,
    LegacyProtected = 3,
    ForeignBusy = 4,
    // Blocking is suppressed, but optional BFE inspection exhausted its
    // startup budget without confirming any owned BLOCK. Not a cleanup proof.
    OpenUnverified = 5,
};

struct WindowsProtectionObservation {
    WindowsProtectionObservedState state{WindowsProtectionObservedState::Unknown};
    bool preexistingGuard{false};
    bool legacyV1Journal{false};
    bool nativeOwnedGuard{false};
    bool foreignGuard{false};
    // Exact owned selective BLOCK is protection too; it is never an open
    // internet or completed owner-release proof.
    bool selectiveGuard{false};
};

[[nodiscard]] bool windowsProtectionOwnerStopRequested(const protection::JournalRecord&) noexcept;

[[nodiscard]] inline bool windowsProtectionOpenAdmissionAllowed(
    const protection::ProtectionMode mode, const WindowsProtectionObservation& observation) noexcept
{
    if (observation.nativeOwnedGuard || observation.preexistingGuard || observation.selectiveGuard ||
        observation.legacyV1Journal || observation.foreignGuard) return false;
    return observation.state == WindowsProtectionObservedState::CleanOpen ||
        (mode == protection::ProtectionMode::NoBlocking &&
            observation.state == WindowsProtectionObservedState::OpenUnverified);
}

struct WindowsProtectionCoordinatorConfig {
    protection::SessionId machineSessionId{};
    protection::ProtectionMode defaultMode{protection::ProtectionMode::NoBlocking};
    std::uint64_t initialGeneration{1U};
    // Monotonic scheduling is independent of the profile/boot validity clock.
    std::function<std::chrono::steady_clock::time_point()> cleanupRetryNow{
        [] { return std::chrono::steady_clock::now(); }};
    // Service startup debt never grants Connect authority. The cleanup hook
    // performs only exact-owned teardown, under the same machine lock as IPC.
    std::function<protection::ProtectionError()> connectionAdmission;
    std::function<protection::ProtectionError()> startupRecovery;
    // Lock-free signal only; a Connect may currently own the machine mutex.
    std::function<void()> cancelUnreadyConnect;
    // Public native conflict detail only; the coordinator applies a whitelist.
    std::function<std::string()> knownWfpConflictCode;
    // Independent exact-owned open-only bootstrap sweep. Never stops/starts an
    // engine, adopts an owner, or waits for the active session's mutex.
    std::function<bool()> emergencyReleaseOwnedPolicy;
    // Atomically mirrors owner retention into the service's final cleanup
    // guard, which outlives this coordinator and every engine on exceptions.
    std::function<void(bool)> retainedReconnectChanged;
    std::function<void(bool)> authorityReadBlocked;
    // The first bootstrap authority attempt may precede coordinator creation.
    // A delayed authenticated Online recovery cannot replenish its Normal window.
    std::optional<std::chrono::steady_clock::time_point> bootstrapRecoveryStartedAt;
    // Read-only retained split-policy check. A no-intent caller can recover a
    // stale same-principal preference before ConnectIntent or engine effects.
    std::function<LocalAgentError(const AuthenticatedDiagnosticActor&, const SplitTunnelPolicy&)>
        validateConnectionSplitPolicy;
    std::function<bool(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&)>
        isDuplicateActiveConnect;
    // Nonblocking executor notification after independent owner opening. The
    // service wakes its existing serialized cleanup timer; the 1500ms Stop
    // lane must never wait for native teardown or the machine operation lease.
    std::function<void()> ownerReleaseCleanupRequested;
    // Atomic-only guard/native interruption, before independent opening. When
    // provided, cancelUnreadyConnect is signalled only after that opening:
    // waking the session watchdog first races its teardown/BFE writer against
    // the independent Stop. Neither hook may wait for serialized cleanup.
    std::function<void()> interruptOwnedProtection;
    // DNS cancellation is independent and nonblocking on the fast Stop lane.
    // Serialized teardown must positively remove owned suffix steering before
    // a completed Stop/Disconnect can be acknowledged.
    std::function<void()> interruptConnectionDns;
    std::function<bool()> disarmConnectionDns;
    // Atomic receipt only: a physically open WFP state is not completed Stop
    // while suffix steering or a DNS answer worker still owes teardown.
    std::function<bool()> connectionDnsCleanupComplete;
    // Service restore captures Stop's epoch before admission/persistence and
    // authorizes only that exact connection after its durable reservation.
    std::function<std::uint64_t()> captureConnectionDnsAuthorizationEpoch;
    std::function<bool(const protection::JournalRecord&, std::uint64_t)> restoreConnectionPolicy;
    // Identity of the machine's current default routes, zero when it has none.
    // The startup worker waits for a network and retries as soon as it changes.
    std::function<std::uint64_t()> networkIdentity;
};

struct WindowsProtectionCoordinatorSnapshot {
    bool initialized{false};
    protection::JournalRecord record{};
    protection::Generation reconnectEpoch{};
    std::optional<WindowsProtectionStateStamp> stamp;
    WindowsProtectionStateStoreError storageError{WindowsProtectionStateStoreError::None};
    protection::ProtectionError error{protection::ProtectionError::Unavailable};
    // The command's own result. `error` may instead carry the retained failure
    // of an earlier automatic connection, which says nothing about a command.
    protection::ProtectionError commandError{protection::ProtectionError::Unavailable};
    WindowsProtectionObservation observation{};
    bool automaticRestoreAdmissionPending{false};
    OwnerStopCleanup ownerStopCleanup{OwnerStopCleanup::None};
    // op94/error: 1 applied, 2 owner Stop, 3 generation/identity, 4 pending
    // cleanup, 5 no requested connection, 6 pause/safe mode, 7 consumed restore,
    // 8 orderly stop, 9 admission pending, 10 native/proof failure.
    std::uint64_t automaticRestoreDecision{0U};
    // op94/cleanup_debt_predicate for decision 10: bitwise failures from the
    // actually evaluated checks. No profile, selection or principal is logged.
    std::uint64_t automaticRestoreSubreason{0U};
};

struct WindowsProtectionAutomaticRestoreFailure {
    static constexpr std::uint64_t ClockUntrusted = 1U;
    static constexpr std::uint64_t BootAnchorMismatch = 2U;
    static constexpr std::uint64_t ClockRegressed = 4U;
    static constexpr std::uint64_t ResumeSelectionMissing = 8U;
    static constexpr std::uint64_t NativeSelectionMissing = 16U;
    static constexpr std::uint64_t ProofMismatch = 32U;
    static constexpr std::uint64_t ProfileExpired = 64U;
    static constexpr std::uint64_t LanProofMissing = 128U;
    static constexpr std::uint64_t EngineUnavailable = 256U;
    static constexpr std::uint64_t AttemptReceipt = 512U;
    static constexpr std::uint64_t PolicyRestore = 1024U;
    static constexpr std::uint64_t Resume = 2048U;
    static constexpr std::uint64_t Authority = 4096U;
    static constexpr std::uint64_t DurableWrite = 8192U;
    static constexpr std::uint64_t BeginProtection = 16384U;
    static constexpr std::uint64_t Admission = 32768U;
    static constexpr std::uint64_t RecoveryWindowExpired = 65536U;
    static constexpr std::uint64_t RetiredDnsCleanup = 131072U;
    static constexpr std::uint64_t RetiredGuardCleanup = 262144U;
    static constexpr std::uint64_t RetiredTunnelCleanup = 524288U;
    static constexpr std::uint64_t UnusableSelectionProof = 1048576U;
};

enum class WindowsProtectionAutomaticRestoreDecision : std::uint64_t {
    RetiredStale = 11U,
    RetiredUnusable = 12U,
};

// A non-Strict service cannot advertise availability while its terminal
// recovery still leaves an exact-owned internet block. SCM may restart it;
// bootstrap teardown gets another independent open-only cleanup attempt.
[[nodiscard]] inline bool windowsProtectionCoordinatorMustStopService(
    const WindowsProtectionCoordinatorSnapshot& snapshot) noexcept
{
    return snapshot.initialized && snapshot.record.mode != protection::ProtectionMode::Strict &&
        !snapshot.observation.selectiveGuard &&
        !protection::retainsReconnectProtection(snapshot.record) &&
        snapshot.record.phase == protection::ProtectionPhase::RecoveryProtected &&
        snapshot.error != protection::ProtectionError::None &&
        (snapshot.observation.nativeOwnedGuard || snapshot.observation.preexistingGuard);
}

// Service transport/environment failures must not bypass the coordinator's
// cleanup budget, or manufacture an endless second recovery loop.
[[nodiscard]] inline bool windowsProtectionCoordinatorOwnsCleanupRetry(
    const WindowsProtectionCoordinatorSnapshot& snapshot) noexcept
{
    return snapshot.initialized && snapshot.record.mode != protection::ProtectionMode::Strict &&
        snapshot.record.phase == protection::ProtectionPhase::RecoveryProtected;
}

class WindowsProtectionAutomaticRecoveryBudget final {
public:
    void observeSuccessfulConnection(const WindowsProtectionCoordinatorSnapshot& snapshot) noexcept
    {
        // A new successful connection is a new recovery episode. Merely
        // seeing a newer persisted generation, a timer or the same Online
        // record must never replenish a failing background loop.
        if (!snapshot.initialized || snapshot.error != protection::ProtectionError::None ||
            snapshot.record.phase != protection::ProtectionPhase::OnlineProtected ||
            snapshot.record.generation.value == 0U || snapshot.record.generation.value == lastOnlineGeneration_)
            return;
        lastOnlineGeneration_ = snapshot.record.generation.value;
        attempts_ = 0U;
        next_ = {};
    }
    [[nodiscard]] bool admit(const std::chrono::steady_clock::time_point now) noexcept
    {
        if (attempts_ >= 3U || (attempts_ != 0U && now < next_)) return false;
        ++attempts_;
        next_ = now + (attempts_ == 1U ? std::chrono::seconds(15) : std::chrono::seconds(60));
        return true;
    }
private:
    std::uint8_t attempts_{0U};
    std::uint64_t lastOnlineGeneration_{0U};
    std::chrono::steady_clock::time_point next_{};
};

struct WindowsProtectionReleasePermit {
    bool allowed{false};
    protection::ProtectionReleaseReason reason{protection::ProtectionReleaseReason::ExplicitOwnerRelease};
    protection::Generation generation{};
};

struct WindowsProtectionSelectionProofResult {
    std::optional<protection::SelectionReference> proof;
    bool originalValidityExpired{false};
    bool lanRestoreProofMissing{false};
    bool originalSelectionRemoved{false};
    bool lanConnected{false};
    bool originalSignedProfile{false};
    bool originalValidityRefreshRequired{false};
    bool startupProofPermanentFailure{false};
    bool startupSuccessor{false};
};

[[nodiscard]] inline protection::SelectionReference windowsProtectionPrimarySelection(
    protection::SelectionReference selection) noexcept
{
    selection.lanRequested = false;
    selection.lanSelectionPresent = false;
    selection.lanSelectionDigest = {};
    return selection;
}

[[nodiscard]] inline bool windowsProtectionMatchesPrimaryWithoutLan(
    const protection::SelectionReference& expected, const WindowsProtectionSelectionProofResult& observed) noexcept
{
    return expected.lanRequested && observed.proof && !observed.originalValidityExpired &&
        !observed.originalSelectionRemoved && !observed.lanRestoreProofMissing &&
        windowsProtectionPrimarySelection(expected) == *observed.proof;
}

class IWindowsProtectionCoordinatorNative {
public:
    [[nodiscard]] virtual protection::ProtectionError beginConnectionProtection()
        { return protection::ProtectionError::None; }
    virtual void stopConnectionProtection() noexcept {}
    [[nodiscard]] virtual protection::ProtectionError configureProtectionMode(protection::ProtectionMode)
        { return protection::ProtectionError::None; }
    [[nodiscard]] virtual protection::ProtectionError admitUserCommand(const AuthenticatedDiagnosticActor&,
        const LocalAgentWireRequest&, const protection::JournalRecord&, const protection::Generation&)
        { return protection::ProtectionError::None; }
    [[nodiscard]] virtual protection::ProtectionError prepareCallerScope(const AuthenticatedDiagnosticActor&)
        { return protection::ProtectionError::None; }
    [[nodiscard]] virtual bool hasUserScopes() const noexcept { return false; }
    // Positive adapter/journal evidence for a handoff. NoBlocking may proceed
    // with explicitly deferred WFP inspection and no confirmed owned BLOCK;
    // its public observation remains unverified. Other modes require CleanOpen.
    [[nodiscard]] virtual bool cleanHandoffNativeProof() { return false; }
    [[nodiscard]] virtual bool resetAfterCompletedOwnerRelease() { return false; }
    // Separate route/DNS absence from harmless late engine/handle retirement.
    [[nodiscard]] virtual bool userInternetReleased() { return false; }
    [[nodiscard]] virtual bool validateUserReattach(const protection::JournalRecord&) { return true; }
    [[nodiscard]] virtual bool userReattachAuthorityUncertain() const noexcept { return false; }
    [[nodiscard]] virtual bool userReattachRetryIntent() const noexcept { return false; }
    [[nodiscard]] virtual bool beginUserReattach(const AuthenticatedDiagnosticActor&,const protection::JournalRecord&) { return true; }
    [[nodiscard]] virtual bool completeUserReattach(const protection::JournalRecord&) { return true; }
    [[nodiscard]] virtual protection::ClockSample trustedClock() = 0;
    [[nodiscard]] virtual WindowsProtectionObservation observeProtection() = 0;
    [[nodiscard]] virtual bool guardedEngineAvailable(
        const std::optional<LocalAgentSessionSelection>& selection) = 0;
    // Temporary accepted legacy AWG path; it never claims agent protection.
    [[nodiscard]] virtual bool unmanagedEngineAvailable(const LocalAgentSessionSelection&) { return false; }
    [[nodiscard]] virtual WindowsProtectionSelectionProofResult originalSelectionProof(
        const std::optional<LocalAgentSessionSelection>& selection) = 0;
    // Called only after durable requested authority and independent owner Stop
    // have been checked. A native implementation may recover a lost locator,
    // but must still prove this exact captured selection and its original lease.
    [[nodiscard]] virtual WindowsProtectionSelectionProofResult restoreOriginalSelectionProof(
        const protection::SelectionReference&)
        { return originalSelectionProof(std::nullopt); }
    // Only an authenticated imported capsule can authorize a signed successor.
    // The locator attestation never authorizes searching another candidate.
    [[nodiscard]] virtual WindowsProtectionSelectionProofResult restoreReplacementSelectionProof(
        const protection::SelectionReference&, const protection::Digest32&) { return {}; }
    [[nodiscard]] virtual std::optional<protection::Digest32> startupSelectionContinuity(
        const protection::SelectionReference&) { return std::nullopt; }
    [[nodiscard]] virtual WindowsProtectionSelectionProofResult restoreSuccessorSelectionProof(
        const protection::SelectionReference&, const std::optional<protection::Digest32>&) { return {}; }
    [[nodiscard]] virtual protection::ConnectionReadinessEvidence readinessEvidence() = 0;
    [[nodiscard]] virtual bool connectionPayloadRetired() { return false; }

    [[nodiscard]] virtual protection::ProtectionError armAndObserveBlock(
        const protection::Generation& expected) = 0;
    [[nodiscard]] virtual protection::ProtectionError stopAllAndProveClean(
        protection::ProtectionReleaseReason reason,
        const protection::Generation& expected) = 0;
    [[nodiscard]] virtual protection::ProtectionError releaseOwnedGuard(
        protection::ProtectionReleaseReason reason,
        const protection::Generation& expected) = 0;
    // Serialized teardown followed by an independently fresh release proof.
    // Successful teardown may authorize a fresh internal release attempt key;
    // it must not replace release admission's current debt evidence.
    [[nodiscard]] virtual protection::ProtectionError stopAllAndReleaseOwnedGuard(
        protection::ProtectionReleaseReason reason, const protection::Generation& expected)
    {
        const auto cleaned = stopAllAndProveClean(reason, expected);
        return cleaned == protection::ProtectionError::None ? releaseOwnedGuard(reason, expected) : cleaned;
    }
    // Non-Strict terminal recovery or an accepted explicit owner Stop (after
    // native suppression). Exact-owned WFP can be opened even when
    // stale cleanup journals prevent ordinary release; foreign policy is never
    // touched. The coordinator preserves the cleanup error independently.
    [[nodiscard]] virtual protection::ProtectionError releaseNormalFailureGuard(
        protection::ProtectionReleaseReason reason, const protection::Generation& expected)
        { return releaseOwnedGuard(reason, expected); }
    [[nodiscard]] virtual protection::ProtectionError resumeOriginalSelection(
        const protection::SelectionReference& selection,
        const protection::Generation& expected) = 0;

    virtual ~IWindowsProtectionCoordinatorNative() = default;
};

class WindowsProtectionCoordinator final : public IProtectionControl {
public:
    WindowsProtectionCoordinator(
        WindowsProtectionStateStore& store,
        IWindowsProtectionCoordinatorNative& native,
        WindowsProtectionCoordinatorConfig config);
    ~WindowsProtectionCoordinator() override;

    [[nodiscard]] WindowsProtectionCoordinatorSnapshot initialize();
    // The service worker uses the generation captured when startup authority
    // first becomes readable. The explicit generation overload fences stale
    // restore work and is also exercised directly by offline fixtures.
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot retryStartupConnectionRestore();
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot restoreConnectionAfterUnexpectedRestart(
        const protection::Generation& expected);
    [[nodiscard]] bool recordOrderlyServiceStop(bool systemShutdown = false);
    void failConnectionRestore(const protection::Generation& expected, protection::ProtectionError error);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot tick();
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot observeConnection();
    // Service-only native environment work shares the IPC/timer machine lock.
    void runSerializedNative(const std::function<void()>& operation);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot stopForService(bool systemShutdown);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot recoverAfterRuntimeFailure();
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot snapshot() const;
    [[nodiscard]] bool allowsNoBlockingWarmStandby() const noexcept;
    [[nodiscard]] WindowsProtectionReleasePermit releasePermit() const noexcept;
    [[nodiscard]] bool allowsNativeRelease(
        protection::ProtectionReleaseReason reason) const noexcept;
    [[nodiscard]] bool allowsNativeRelease(
        protection::ProtectionReleaseReason reason,
        protection::Generation generation) const noexcept;

    [[nodiscard]] protection::Generation captureGeneration() const noexcept override;
    [[nodiscard]] ProtectionSnapshot ownerReleaseStatus(const AuthenticatedDiagnosticActor&) override;
    [[nodiscard]] ProtectionSnapshot reconnectStatus(const AuthenticatedDiagnosticActor&,
        const protection::Generation&) override;
    // Emergency interruption remains latched until explicit Stop proves full
    // native quiescence and resets the guard under its mutation leases.
    [[nodiscard]] bool unsafeNonStrictRelease() const noexcept
        { return !fastOwnerReleased_.load(std::memory_order_acquire) &&
            nativeInterruptionPending_.load(std::memory_order_acquire) &&
            independentSweeps_.load(std::memory_order_acquire) == 0U &&
            !normalEmergencyOpened_.load(std::memory_order_acquire); }
    [[nodiscard]] LocalAgentWireResponse handle(
        const AuthenticatedDiagnosticActor& actor,
        const LocalAgentWireRequest& request,
        const protection::Generation& captured,
        const std::function<LocalAgentWireResponse()>& legacy) override;

private:
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot restoreConnectionAfterRestartLocked(
        const protection::Generation& expected);
    struct PendingOwnerStop;
    struct PendingNormalTerminalCertificate;
    struct NegativePublicationState;
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot initializeLocked(bool allowBlockingRecovery = true);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot failConnectionRestoreLocked(protection::ProtectionError,
        WindowsProtectionStateStoreError = WindowsProtectionStateStoreError::None,
        std::uint64_t subreason = 0U);
    [[nodiscard]] std::optional<protection::JournalRecord> startupRestoreRequestLocked() const;
    void adoptStartupRestoreLocked(const std::optional<protection::JournalRecord>& request);
    void followStartupRestoreNetworkLocked(std::chrono::steady_clock::time_point now);
    [[nodiscard]] bool resumesAfterNormalReleaseLocked() const;
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot retireUnusableStartupSelectionLocked(
        protection::ProtectionError reason, std::optional<protection::ClockSample> cleanIdleClock = std::nullopt);
    [[nodiscard]] protection::JournalRecord initialRecordLocked(
        const WindowsProtectionObservation& observation,
        const protection::ClockSample& clock) const;
    [[nodiscard]] protection::ProtectionCapabilities currentCapabilitiesLocked(
        const std::optional<LocalAgentSessionSelection>& selection) const;
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot snapshotLocked(
        protection::ProtectionError error,
        WindowsProtectionStateStoreError storageError = WindowsProtectionStateStoreError::None) const;
    [[nodiscard]] LocalAgentWireResponse responseFromSnapshot(
        const LocalAgentWireRequest& request,
        const WindowsProtectionCoordinatorSnapshot& snapshot) const;
    [[nodiscard]] protection::RequestActor requestActor(
        const AuthenticatedDiagnosticActor& actor) const noexcept;
    [[nodiscard]] protection::IdempotencyKey idempotencyFor(
        const LocalAgentWireRequest& request,
        protection::ProtectionCommandKind kind,
        const AuthenticatedDiagnosticActor& actor) const noexcept;
    [[nodiscard]] protection::ProtectionCommand commandFromRequestLocked(
        const AuthenticatedDiagnosticActor& actor,
        const LocalAgentWireRequest& request,
        protection::ProtectionCommandKind kind) const;
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot applyLocked(
        protection::ProtectionCommand command,
        LocalAgentCommand diagnosticCommand = LocalAgentCommand::Capabilities,
        std::optional<protection::Generation> connectAuthority = {});
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot persistAndRunEffectsLocked(
        protection::Decision decision, bool modeOperation = false,
        std::optional<protection::Generation> connectAuthority = {});
    [[nodiscard]] protection::ProtectionError applyNativeEffectLocked(
        const protection::Effect& effect,
        const protection::JournalRecord& record);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot nativeFailedRecoveryLocked(
        protection::ProtectionError error);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot retainReconnectFailureLocked(protection::ProtectionError);
    [[nodiscard]] bool serviceStopMayReleaseLocked() const noexcept;
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot releaseNormalInternetLocked(
        protection::ProtectionReleaseReason reason, protection::ProtectionError cause,
        bool preserveJournalAuthority = false);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot retryOwnerReleaseCleanupLocked(bool requireNativeReset = true,
        bool allowBlockingRecovery = true);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot runOwnerReleaseCleanupPassLocked(bool requireNativeReset,
        bool allowBlockingRecovery);
    [[nodiscard]] LocalAgentWireResponse completePendingOwnerReleaseLocked(const AuthenticatedDiagnosticActor&,
        const LocalAgentWireRequest&, const protection::Generation&);
    void recordOwnerReleaseDebtLocked(unsigned leaf = 0U) const;
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot initializeOwnerStopLocked();
    [[nodiscard]] protection::ProtectionError migrateCompletedOwnerStopMarkerLocked();
    [[nodiscard]] WindowsProtectionStateSaveResult saveRecord(
        const protection::JournalRecord&, const std::optional<WindowsProtectionStateStamp>&,
        std::optional<protection::Generation> connectAuthority = {});
    [[nodiscard]] bool adoptFastOwnerReleaseLocked();
    [[nodiscard]] bool reconnectWindowValidLocked();
    [[nodiscard]] bool liveNormalReconnectLeaseLocked(const protection::JournalRecord&) const;
    [[nodiscard]] bool ensureNormalReconnectDeadlineLocked(const protection::JournalRecord&);
    [[nodiscard]] bool knownNormalOnlineRequestLocked() const;
    void rememberNormalOnlineReadinessAuthorityLocked();
    void trackPendingNormalOnlineReadinessLocked();
    void setAuthorityReadPendingLocked(bool);
    struct IndependentRelease { std::uint64_t epoch; bool opened; };
    [[nodiscard]] std::uint64_t claimIndependentRelease(std::int64_t deadline = 0,
        std::uint64_t generation = 0U,
        std::chrono::steady_clock::time_point publicationDeadline = {});
    [[nodiscard]] IndependentRelease completeIndependentRelease(std::uint64_t epoch);
    [[nodiscard]] IndependentRelease openIndependentPolicy(std::int64_t deadline = 0,
        std::uint64_t generation = 0U);
    [[nodiscard]] bool resetNativeInterruptionAfterQuiescence();
    [[nodiscard]] std::shared_ptr<const WindowsProtectionCoordinatorSnapshot> retryFastOwnerOpening();
    [[nodiscard]] LocalAgentWireResponse releaseOwnerFast(const AuthenticatedDiagnosticActor&,
        const LocalAgentWireRequest&, const protection::Generation&,
        const WindowsProtectionCoordinatorSnapshot&);
    void publishPermit(const protection::Effect& effect, bool allowed) noexcept;
    void clearPermit() noexcept;
    void publishFastSnapshotLocked();
    void retireNormalDeadlineLocked() noexcept;
    [[nodiscard]] bool publishNormalDeadlineLocked(std::chrono::steady_clock::time_point) noexcept;
    [[nodiscard]] WindowsProtectionStateStoreError publishNormalTerminalCertificate(
        const protection::JournalRecord&, const std::optional<WindowsProtectionStateStamp>&,
        std::uint64_t releaseEpoch);
    [[nodiscard]] WindowsProtectionStateStoreError retryPendingNegativePublication(unsigned attempts = 1U);
    [[nodiscard]] std::shared_future<WindowsProtectionStateStoreError> enqueueNegativePublication(
        const std::shared_ptr<const PendingOwnerStop>&,
        const std::shared_ptr<const PendingNormalTerminalCertificate>&, unsigned attempts,
        bool allowLeasedUnknown);
    [[nodiscard]] static WindowsProtectionStateStoreError publishNegativePublication(
        WindowsProtectionStateStore&, const std::shared_ptr<NegativePublicationState>&,
        const std::shared_ptr<const PendingOwnerStop>&,
        const std::shared_ptr<const PendingNormalTerminalCertificate>&, unsigned attempts,
        bool allowLeasedUnknown = false);
    [[nodiscard]] WindowsProtectionStateStoreError waitForNegativePublication(
        std::chrono::steady_clock::time_point deadline, std::uint64_t releaseEpoch);
    [[nodiscard]] WindowsProtectionCoordinatorSnapshot retryPendingNegativeAuthorityLocked();
    void reconcileDurableNegativePublication(const protection::JournalRecord&);
    static void reconcileDurableNegativePublication(const std::shared_ptr<NegativePublicationState>&,
        const protection::JournalRecord&);
    [[nodiscard]] protection::ProtectionError configureNativeProtectionMode(protection::ProtectionMode);
    void retirePendingNoBlockingRequest(const protection::IdempotencyKey&);
    [[nodiscard]] LocalAgentWireResponse fastStatusResponse(const AuthenticatedDiagnosticActor&,
        const LocalAgentWireRequest&, const WindowsProtectionCoordinatorSnapshot&,
        protection::ProtectionError overrideError = protection::ProtectionError::None);

    WindowsProtectionStateStore& store_;
    // Async writes require a genuinely owned IO adapter. A borrowed store
    // cannot enqueue work that might survive its caller; Stop reports debt.
    std::shared_ptr<WindowsProtectionStateStore> publicationStore_;
    IWindowsProtectionCoordinatorNative& native_;
    WindowsProtectionCoordinatorConfig config_;

    mutable std::mutex mutex_;
    // Disk writes alone share this lease: engine retirement never owns it.
    std::mutex journalWriteMutex_;
    // Only independent negative-authority leaf writes share this lane. It
    // never waits for main-journal, native-policy or engine work.
    std::atomic<std::int64_t> negativePublicationOpeningDeadlineTicks_{0};
    // Jobs retain immutable tokens and an owned completion sink, never this,
    // native_, config_, or the caller's referenced store.
    std::mutex negativePublicationTasksMutex_;
    std::vector<std::shared_future<WindowsProtectionStateStoreError>> negativePublicationTasks_;
    struct PendingNormalTerminalCertificate {
        protection::JournalRecord record;
        std::optional<WindowsProtectionStateStamp> stamp;
        std::uint64_t releaseEpoch{0U};
        WindowsProtectionStateStoreError error{WindowsProtectionStateStoreError::Unavailable};
    };
    // A failed negative publication is still revoked RAM authority. Keep its
    // exact bytes until a durable certificate/main release supersedes them;
    // journal reload must never turn the old Online image into a new request.
    struct PendingOwnerStop {
        WindowsProtectionStopTombstone tombstone;
        WindowsProtectionStateStoreError error{WindowsProtectionStateStoreError::Unavailable};
        // An unbound leaf with no readable floor is permitted only while an
        // owned journal lease and this shared per-IO writer debt fence Start.
        std::shared_ptr<WindowsProtectionUnknownPublicationDebt> unknownPublicationDebt;
    };
    // Native sweep/reset epochs are not publication identities. Stop retains
    // its exact immutable payload, and does not discard a pending Normal
    // certificate until an applicable durable Stop/main release supersedes it.
    struct NegativePublicationState {
        std::mutex independentCertificateMutex;
        std::mutex completionMutex;
        std::atomic<std::shared_ptr<const PendingNormalTerminalCertificate>> normal;
        std::atomic<std::shared_ptr<const PendingOwnerStop>> stop;
        std::atomic<bool> ownerReleased{false};
        std::atomic<bool> retryQueued{false};
    };
    std::shared_ptr<NegativePublicationState> negativePublicationState_{std::make_shared<NegativePublicationState>()};
    // These aliases keep the synchronous authority code on the same owned
    // atomics/mutex as the worker's completion sink.
    std::mutex& independentCertificateMutex_{negativePublicationState_->independentCertificateMutex};
    std::atomic<std::shared_ptr<const PendingNormalTerminalCertificate>>& pendingNormalTerminalCertificate_{negativePublicationState_->normal};
    std::atomic<std::shared_ptr<const PendingOwnerStop>>& pendingOwnerStop_{negativePublicationState_->stop};
    // Ownership is reserved before disk I/O. Stop uses only this short lease,
    // never the disk-write mutex or a fresh journal read.
    mutable std::mutex authorityMutex_;
    std::atomic<std::shared_ptr<const WindowsProtectionCoordinatorSnapshot>> ownerAuthority_;
    std::atomic<bool>& fastOwnerReleased_{negativePublicationState_->ownerReleased};
    bool fastOwnerReleaseAdopted_{false};
    std::atomic<std::shared_ptr<const WindowsProtectionCoordinatorSnapshot>> fastOwnerRelease_;

    bool initialized_{false};
    bool journalReloadPending_{false};
    std::optional<std::chrono::steady_clock::time_point> initializationRecoveryStartedAt_;
    std::atomic<bool> authorityReadPending_{false};
    std::atomic<bool> metadataReattachInProgress_{false};
    std::atomic<bool> newerJournalPending_{false};
    std::atomic<bool> ownerStopNeedsJournalBinding_{false};
    // Published before ownerStopNeedsJournalBinding_'s release store. A later
    // request cannot replace it while that accepted fast Stop remains fenced.
    protection::RequestActor ownerStopBindingActor_{};
    bool journalAuthorityValid_{false};
    std::string nativeConnectFailureCode_;
    protection::JournalRecord record_{};
    protection::Generation reconnectEpoch_{};
    // Authenticated IdleOpen journal certificate; a fresh native observation
    // still has to prove release. Revoked before a later request can arm.
    std::atomic<bool> normalTerminalReleaseDurable_{false};
    // Preference publication failures retain the live connection and retry
    // the exact existing reducer stage; they never become terminal cleanup.
    std::optional<protection::Decision> pendingModeDecision_;
    std::optional<WindowsProtectionStateStamp> stamp_;
    WindowsProtectionObservation observation_{};
    WindowsProtectionStateStoreError lastStorageError_{WindowsProtectionStateStoreError::None};
    protection::ProtectionError lastError_{protection::ProtectionError::Unavailable};
    protection::ProtectionError automaticRestoreFailure_{protection::ProtectionError::None};
    std::chrono::steady_clock::time_point nextNormalCleanupRetry_{};
    std::uint8_t normalCleanupRetryAttempts_{0U};
    bool normalReconnectReleased_{false};
    // Explicit Stop already opened owned WFP. Engine/journal retirement is a
    // separate debt and never authorizes rearming the selected blocking mode.
    bool ownerReleaseCleanupPending_{false};
    // The failed-pass budget and outcome belong to one exact Stop generation.
    protection::Generation ownerReleaseRetryGeneration_{};
    std::uint8_t ownerReleaseFailedPasses_{0U};
    OwnerStopCleanup ownerReleaseEscalation_{OwnerStopCleanup::None};
    std::chrono::steady_clock::time_point nextOwnerReleaseCleanupRetry_{};
    // Stable numeric diagnostics for the last serialized cleanup attempt.
    // Predicate bits are emitted from existing state, without fresh native IO.
    enum class OwnerReleaseDebt : std::uint8_t {
        None, BindingAuthority, NewerAuthority, IndependentSweep, FastOpen,
        SelectorOpen, JournalAuthority, StopAll, NativeReset, ForeignGuard,
        OwnedGuard, PayloadInternet, MaintenanceIntent, Receipt, FinalDurability, ConnectionDns,
    };
    OwnerReleaseDebt ownerReleaseDebt_{OwnerReleaseDebt::None};
    protection::ProtectionError ownerReleaseDebtError_{protection::ProtectionError::None};
    WindowsProtectionStateStoreError ownerReleaseDebtStorage_{WindowsProtectionStateStoreError::None};
    std::chrono::steady_clock::time_point nextStartupRecoveryRetry_{};
    std::chrono::steady_clock::time_point nextReconnectCleanup_{};
    std::uint8_t startupRecoveryAttempts_{0U};
    bool startupRecoveryComplete_{false};
    std::optional<protection::Generation> startupRestoreGeneration_;
    // A sign-in the journal accepted before its receipt became durable.
    struct StartupRestoreHandover {
        protection::JournalRecord request;
        protection::Generation generation;
    };
    std::optional<StartupRestoreHandover> startupRestoreHandover_;
    protection::ClockSample startupRestoreBoot_{};
    std::optional<protection::Generation> onlineOutageGeneration_;
    struct RetiredOutage {
        protection::PrincipalIdentity owner;
        std::optional<protection::SelectionReference> selection;
        std::chrono::steady_clock::time_point observedAt;
    };
    std::optional<RetiredOutage> retiredOutage_;
    std::optional<protection::Generation> failedRestoreCleanupGeneration_;
    std::chrono::steady_clock::time_point nextStartupRestore_{};
    std::optional<std::chrono::steady_clock::time_point> startupRestoreReadinessDeadline_;
    std::chrono::seconds startupRestoreBackoff_{3};
    std::optional<std::uint64_t> startupRestoreNetwork_;
    std::chrono::steady_clock::time_point lastStartupRestoreAttempt_{};
    std::chrono::steady_clock::time_point nextSafeModeAttempt_{};
    std::optional<std::chrono::steady_clock::time_point> normalUnreadyDeadline_;
    std::optional<protection::JournalRecord> normalLeaseAuthority_;
    // Last positively observed, durably authenticated live request. This is
    // release-only authority while later journal/metadata reads are unknown.
    std::optional<WindowsProtectionCoordinatorSnapshot> normalOnlineReadinessAuthority_;
    // Since when the session's readiness could not be read (lock busy).
    std::optional<std::chrono::steady_clock::time_point> unknownReadinessSince_;
    // 0 = no lease; positive = deadline; -1 = interrupted. Quiescence is
    // proven by the sweep counter, never by overwriting a deadline sentinel.
    std::atomic<std::int64_t> normalConnectDeadlineTicks_{0};
    std::atomic<std::uint64_t> normalConnectDeadlineGeneration_{0U};
    std::atomic<bool> terminalNormalInterrupt_{false};
    std::atomic<bool> normalEmergencyOpened_{false};
    std::atomic<bool> nativeInterruptionPending_{false};
    // Only short publication/reset boundaries hold this mutex. Every native
    // sweep owns one count; a newer epoch invalidates older status publication.
    std::mutex sweepStateMutex_;
    std::uint64_t releaseEpoch_{0U};
    std::atomic<unsigned> independentSweeps_{0U};

    std::atomic<bool> permitAllowed_{false};
    std::atomic<std::uint8_t> permitReason_{0U};
    std::atomic<std::uint64_t> permitGeneration_{0U};
    std::atomic<std::shared_ptr<const WindowsProtectionCoordinatorSnapshot>> fastSnapshot_;
    std::atomic<bool> suppressBlocking_{false};
    std::atomic<bool> pendingNoBlocking_{false};
    std::mutex modeControlMutex_;
    protection::Digest32 pendingNoBlockingPrincipal_{}; // guarded by modeControlMutex_
    protection::Digest32 pendingNoBlockingRequest_{}; // exact key and body, guarded by modeControlMutex_
    protection::Generation pendingNoBlockingGeneration_{}; // authority before a later Stop
};

} // namespace devour::agent
