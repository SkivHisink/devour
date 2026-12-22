#pragma once

#include "diagnostics/DiagnosticLog.h"

#include <chrono>
#include <string_view>

namespace devour::diagnostics {

// Append only. Transport spans overlap the more detailed connect phases.
enum class SpanPhase : std::uint64_t {
    ListenerCreate = 1U, Accept, Admission, Dispatch, LeaseAcquire, Handler, Ack,
    SessionAdmission, JournalPrepare, NativeAdapterCreate, NetworkPrepare,
    RouteDnsCommit, Publication, CoordinatorAdmission, SessionLockWait,
    SessionLockHold, CoordinatorLockHold,
    NativeLibraryCreate,
    // 19+: connect-speed-0414c subdivisions. Existing phase 18 still includes
    // native adapter preflight and creation; it has never meant DLL load alone.
    CoordinatorAuthorityAdopt, CoordinatorOwnerCleanup, CoordinatorUserAdmission,
    CoordinatorCallerScope, CoordinatorInterruptionReset, CoordinatorStartupRecovery,
    CleanupFastOpen, CleanupSelectors, CleanupStopAll, CleanupGuardRelease,
    CleanupDebtProof, StrictDebtProof, IndependentDebtProof, RetirementWait,
    RegistryDestroy, LegacyFirewallCleanup,
    WfpObservation, WfpNativeObservation, WfpReconcile,
    ProtectionLogicalSave, ProtectedWrite, ProtectedFlush, ProtectedReplace,
    ProtectedReadback, NativeOuterPreflight, NativeReadiness, NativeInnerPreflight,
    NativeWorkerQueue, NativeMutationWait, NativeMutationHold, NativeCreateApi,
    ResponsiveEnqueue, ResponsiveWorkerStart, ResponsiveMutexWait, ResponsiveRpc,
    ResponsiveCompletion, ResponsiveLoopExit, ConnectToFirstHealth,
    PipeActorCapture, PipePolicyResolve, PipeHandshake, PipeFrameDecode,
    ServiceInterServe, ServiceEnvironment, ServiceLaneRecovery,
    NoIntentPreflight, SessionPublicationJournal, SessionPublicationProbe,
    FirstNativeProof,
    DebtInventory,
    ProtectedNamespace, ProtectedSeal, ProtectedAtomicSave, ProtectedLogicalReadback,
    WfpEngineOpen, WfpInventory, ProtectedRetryWait,
    NativeScmInventory, NativeReadinessWait, NetworkJournalRetryWait,
    WfpLockWait, WfpLockHold, WfpTransactionReadback, StateStoreLockWait,
    EnvironmentForeignRoute, EnvironmentNetworkScope, EnvironmentNativeProof,
    // Aggregated native substeps. Count is invocations/items, not log entries;
    // nested categories overlap their enclosing readback/sweep duration.
    ProtectedReadbackDetails, ProtectedReadbackPredicate, ProtectedReadbackLease,
    ProtectedReadbackOpen, ProtectedReadbackMetadata, ProtectedReadbackSecurity,
    ProtectedReadbackAcl, ProtectedReadbackRead, ProtectedReadbackCompare,
    ProtectedPathKnownFolder, ProtectedPathOpen, ProtectedPathMetadata,
    ProtectedPathCanonical, ProtectedPathSecurity, ProtectedPathAcl,
    ProtectedPathVolumeInformation, ProtectedPathDriveType,
    WfpOwnedBlockSweep, WfpProviderLookup, WfpSubLayerLookup,
    WfpTransitionProviderLookup, WfpTransitionSubLayerLookup,
    WfpLayerEnumCreate, WfpLayerEnumPage, WfpLayerEnumDestroy,
    WfpFilterEnumCreate, WfpFilterEnumPage, WfpFilterEnumDestroy, WfpMemoryFree,
    WfpLayerItems, WfpFilterItems, WfpLayerEmptyPage, WfpLayerShortPage,
    WfpLayerFullPage, WfpFilterEmptyPage, WfpFilterShortPage,
    WfpFilterFullPage, WfpOwnedBlockCandidates,
    ServiceProtectionPoll, LanDnsDiscovery,
    NativeDnsPoll, InverseDnsPoll,
};

using SpanClock = std::chrono::steady_clock;

inline std::uint64_t spanMicroseconds(SpanClock::duration duration) noexcept
{
    const auto value = std::chrono::duration_cast<std::chrono::microseconds>(duration).count();
    return value > 0 ? static_cast<std::uint64_t>(value) : 0U;
}

struct RequestTrace {
    std::uint64_t correlation{0U};
    std::uint64_t correlationHigh{0U};
    std::uint64_t command{0U};
    SpanClock::time_point started{SpanClock::now()};
    bool detail{true};
};

// Only canonical random request UUIDs are admitted, never arbitrary request text.
inline RequestTrace requestTrace(std::string_view uuid, std::uint64_t command,
    SpanClock::time_point started = SpanClock::now()) noexcept
{
    RequestTrace result{.command = command, .started = started};
    if (uuid.size() != 36U) return result;
    unsigned digits = 0U;
    for (std::size_t index = 0U; index < uuid.size(); ++index) {
        const auto ch = uuid[index];
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (ch != '-') return {.command = command, .started = started};
            continue;
        }
        const unsigned value = ch >= '0' && ch <= '9' ? static_cast<unsigned>(ch - '0')
            : ch >= 'a' && ch <= 'f' ? static_cast<unsigned>(ch - 'a') + 10U : 16U;
        if (value > 15U) return {.command = command, .started = started};
        auto& half = digits++ < 16U ? result.correlationHigh : result.correlation;
        half = (half << 4U) | value;
    }
    return result;
}

inline thread_local RequestTrace currentRequestTrace{};

// A responsive caller starts before its transport creates the random request
// UUID. Capture the first detailed request (or the first suppressed poll if
// all requests are steady), without sharing TLS between threads.
inline thread_local RequestTrace* requestTraceCapture = nullptr;
// 0 unspecified, 1 optional Client API route capture, 2 first native proof,
// 3 restorative tunnel work.
inline constexpr std::uint64_t RecoveryRequestPurpose = 3U;
inline thread_local std::uint64_t currentRequestPurpose = 0U;
inline thread_local auto currentRequestDeadline = (SpanClock::time_point::max)();
class RequestDeadlineScope final {
public:
    explicit RequestDeadlineScope(const SpanClock::time_point deadline) noexcept
        : previous_(currentRequestDeadline)
    {
        if (deadline < previous_) currentRequestDeadline = deadline;
    }
    ~RequestDeadlineScope() { currentRequestDeadline = previous_; }
    RequestDeadlineScope(const RequestDeadlineScope&) = delete;
    RequestDeadlineScope& operator=(const RequestDeadlineScope&) = delete;
private:
    SpanClock::time_point previous_;
};
class RequestPurposeScope final {
public:
    explicit RequestPurposeScope(const std::uint64_t purpose) noexcept
        : previous_(currentRequestPurpose) { currentRequestPurpose = purpose; }
    ~RequestPurposeScope() { currentRequestPurpose = previous_; }
    RequestPurposeScope(const RequestPurposeScope&) = delete;
    RequestPurposeScope& operator=(const RequestPurposeScope&) = delete;
private:
    std::uint64_t previous_;
};
class RequestTraceCaptureScope final {
public:
    explicit RequestTraceCaptureScope(RequestTrace& target) noexcept
        : previous_(requestTraceCapture) { requestTraceCapture = &target; }
    ~RequestTraceCaptureScope() { requestTraceCapture = previous_; }
    RequestTraceCaptureScope(const RequestTraceCaptureScope&) = delete;
    RequestTraceCaptureScope& operator=(const RequestTraceCaptureScope&) = delete;
private:
    RequestTrace* previous_;
};
inline void captureRequestTrace(const RequestTrace& trace, bool detail = true) noexcept
{
    if (requestTraceCapture && ((!requestTraceCapture->correlation && !requestTraceCapture->correlationHigh) ||
            (!requestTraceCapture->detail && detail))) {
        *requestTraceCapture = trace;
        requestTraceCapture->detail = detail;
    }
}

class RequestTraceScope final {
public:
    explicit RequestTraceScope(RequestTrace trace) noexcept : previous_(currentRequestTrace)
    { currentRequestTrace = trace; }
    ~RequestTraceScope() { currentRequestTrace = previous_; }
    RequestTraceScope(const RequestTraceScope&) = delete;
    RequestTraceScope& operator=(const RequestTraceScope&) = delete;
private:
    RequestTrace previous_;
};

inline void recordSpan(Event event, SpanPhase phase, const RequestTrace& trace,
    SpanClock::time_point started, SpanClock::time_point ended) noexcept
{
    record(event, {
        {Field::RequestCorrelation, trace.correlation},
        {Field::RequestCorrelationHigh, trace.correlationHigh},
        {Field::Command, trace.command}, {Field::SpanPhase, static_cast<std::uint64_t>(phase)},
        {Field::DurationMicroseconds, spanMicroseconds(ended - started)},
        {Field::ElapsedMicroseconds, spanMicroseconds(ended - trace.started)},
    });
}

// Enqueue only; no diagnostic filesystem access or blocking locks on this thread.
class DiagnosticSpan final {
public:
    explicit DiagnosticSpan(SpanPhase phase, Event event = Event::ConnectPhase) noexcept
        : trace_(currentRequestTrace), started_(SpanClock::now()), phase_(phase), event_(event) { }
    ~DiagnosticSpan() { finish(); }
    DiagnosticSpan(const DiagnosticSpan&) = delete;
    DiagnosticSpan& operator=(const DiagnosticSpan&) = delete;
    void finish() noexcept
    {
        if (!finished_) {
            recordSpan(event_, phase_, trace_, started_, SpanClock::now());
            finished_ = true;
        }
    }
private:
    RequestTrace trace_;
    SpanClock::time_point started_;
    SpanPhase phase_;
    Event event_;
    bool finished_{false};
};

} // namespace devour::diagnostics
