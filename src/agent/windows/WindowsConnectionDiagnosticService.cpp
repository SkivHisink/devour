#include "agent/windows/WindowsConnectionDiagnosticService.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <atomic>
#include <limits>
#include <mutex>
#include <stop_token>
#include <utility>

namespace devour::agent {
namespace {

// One process-wide slot, including injected executors and separate service
// facades. It is released only after the owning native work has returned.
std::atomic<bool> ProcessDiagnosticSlot{false};

struct ProcessRetention { std::shared_ptr<void> state; };
ProcessRetention& processRetention()
{
    // Initialized before admission; intentionally never destroyed at shutdown.
    static auto* const retention = new ProcessRetention();
    return *retention;
}

struct AdmissionReservation {
    bool held{false};
    ~AdmissionReservation() { release(); }
    void release() noexcept { if (held) { held = false; ProcessDiagnosticSlot.store(false, std::memory_order_release); } }
    void transfer() noexcept { held = false; }
};

std::optional<OpaqueJobId> randomJobId()
{
    std::array<std::uint8_t, 16> bytes{};
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return std::nullopt;
    bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0fU) | 0x40U);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3fU) | 0x80U);
    constexpr char Hex[] = "0123456789abcdef";
    std::string id;
    id.reserve(36);
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (index == 4 || index == 6 || index == 8 || index == 10) id.push_back('-');
        id.push_back(Hex[bytes[index] >> 4U]); id.push_back(Hex[bytes[index] & 0x0fU]);
    }
    return id;
}

class ProcessExecutor final : public IWindowsConnectionDiagnosticExecutor {
public:
    ProcessExecutor()
    {
        work_ = CreateThreadpoolWork(workCallback, this, nullptr);
        timer_ = CreateThreadpoolTimer(timerCallback, this, nullptr);
    }
    [[nodiscard]] bool ready() const noexcept { return work_ && timer_; }
    bool submit(std::function<void()> work, std::function<void()> observeDeadline) noexcept override
    {
        try {
            std::scoped_lock lock(mutex_);
            if (!ready() || pending_) return false;
            pending_ = std::move(work); monitor_ = std::move(observeDeadline);
            LARGE_INTEGER relative{}; relative.QuadPart = -100000LL; // 10ms initial / 25ms poll
            FILETIME due{}; due.dwLowDateTime = relative.LowPart;
            due.dwHighDateTime = static_cast<DWORD>(relative.HighPart);
            SetThreadpoolTimer(timer_, &due, 25U, 0U);
            SubmitThreadpoolWork(work_);
            return true;
        } catch (...) { return false; }
    }
private:
    static void CALLBACK workCallback(PTP_CALLBACK_INSTANCE, void* context, PTP_WORK) noexcept
    {
        auto& self = *static_cast<ProcessExecutor*>(context);
        std::function<void()> work;
        try {
            { std::scoped_lock lock(self.mutex_); work = self.pending_; }
            if (work) work();
        } catch (...) { }
        { std::scoped_lock lock(self.mutex_);
            SetThreadpoolTimer(self.timer_, nullptr, 0U, 0U);
            self.pending_ = {}; self.monitor_ = {}; }
    }
    static void CALLBACK timerCallback(PTP_CALLBACK_INSTANCE, void* context, PTP_TIMER) noexcept
    {
        auto& self = *static_cast<ProcessExecutor*>(context);
        if (self.monitorActive_.test_and_set(std::memory_order_acquire)) return;
        try {
            std::function<void()> monitor;
            { std::scoped_lock lock(self.mutex_); monitor = self.monitor_; }
            if (monitor) monitor();
        } catch (...) { }
        self.monitorActive_.clear(std::memory_order_release);
    }
    // The process owns this fixed object and its threadpool handles until exit.
    // No service destructor waits for or frees a live synchronous OS call.
    std::mutex mutex_;
    PTP_WORK work_{nullptr};
    PTP_TIMER timer_{nullptr};
    std::function<void()> pending_, monitor_;
    std::atomic_flag monitorActive_ = ATOMIC_FLAG_INIT;
};

bool approvedConfiguration(const WindowsConnectionDiagnosticServiceConfiguration& config) noexcept
{
    if (!config.endpointPolicyApproved || config.endpoints.empty() || config.endpoints.size() > 2U) return false;
    for (const auto& endpoint : config.endpoints) {
        if (endpoint.policyEpoch == 0 || endpoint.asciiHost.empty() || endpoint.asciiHost.size() > 253U ||
            endpoint.originFormPath.empty() || endpoint.originFormPath.size() > 256U || endpoint.originFormPath[0] != '/' ||
            endpoint.asciiHost.front() == '.' || endpoint.asciiHost.back() == '.' ||
            endpoint.originFormPath.find_first_of("\r\n?#") != std::string::npos) return false;
        if (std::any_of(endpoint.asciiHost.begin(), endpoint.asciiHost.end(), [](const unsigned char c) {
                return !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'); })) return false;
        if (std::any_of(endpoint.originFormPath.begin(), endpoint.originFormPath.end(), [](const unsigned char c) {
                return c < 0x21U || c > 0x7eU; })) return false;
        if (endpoint.requireExitRegion && (endpoint.expectedExitRegion.empty() || endpoint.expectedExitRegion.size() > 16U)) return false;
    }
    return true;
}

std::uint32_t milliseconds(const std::int64_t start, const std::int64_t end) noexcept
{
    if (start < 0 || end < start) return 0U;
    const auto distance = static_cast<std::uint64_t>(end) - static_cast<std::uint64_t>(start);
    return distance <= 15000000000ULL ? static_cast<std::uint32_t>(distance / 1000000ULL) : 0U;
}

ConnectionDiagnosticReason publicReason(const WindowsDiagnosticNativeReason reason) noexcept
{
    using N = WindowsDiagnosticNativeReason; using P = ConnectionDiagnosticReason;
    switch (reason) {
    case N::None: return P::None;
    case N::BindingUnproven: return P::BindingUnproven;
    case N::BindingEscaped: return P::BindingEscaped;
    case N::LocalProxy: return P::LocalProxy;
    case N::PrerequisiteUnavailable: return P::PrerequisiteUnavailable;
    case N::DnsUnanswered: return P::DnsUnanswered;
    case N::EngineNotReady: return P::EngineNotReady;
    case N::HandshakeStale: return P::HandshakeStale;
    case N::PeerReceiveUnobserved: return P::PeerReceiveUnobserved;
    case N::TlsUnconfirmed: return P::TlsUnconfirmed;
    case N::Non204: return P::Non204;
    case N::ExitIdentityUnconfirmed: return P::ExitIdentityUnconfirmed;
    case N::Deadline: return P::Deadline;
    case N::UserCancelled: return P::UserCancelled;
    case N::SessionChanged: return P::SessionChanged;
    case N::Busy: return P::Busy;
    case N::DrainPending: return P::DrainPending;
    case N::NativeUnavailable: return P::NativeUnavailable;
    }
    return P::NativeUnavailable;
}

constexpr std::array<WindowsDiagnosticNativeEvidence, 4> RequiredEvidence{
    WindowsDiagnosticNativeEvidence::BoundDns,
    WindowsDiagnosticNativeEvidence::AuthenticatedEngineHandshakePeerRx,
    WindowsDiagnosticNativeEvidence::BoundEgress,
    WindowsDiagnosticNativeEvidence::BoundHttps204};

} // namespace

std::shared_ptr<IWindowsConnectionDiagnosticExecutor> makeWindowsConnectionDiagnosticProcessExecutor()
{
    static ProcessExecutor* const executor = new ProcessExecutor();
    return executor->ready() ? std::shared_ptr<IWindowsConnectionDiagnosticExecutor>(executor,
        [](IWindowsConnectionDiagnosticExecutor*) {}) : nullptr;
}

struct WindowsConnectionDiagnosticService::State : std::enable_shared_from_this<State> {
    struct Job {
        AuthenticatedDiagnosticActor actor;
        OpaqueOperationId operation;
        WindowsConnectionDiagnosticBinding binding;
        ConnectionDiagnosticJobStatus status;
        std::stop_source stop;
        WindowsDiagnosticSteadyTime admittedAt, jobDeadline, stageDeadline{}, lastObserved{};
        std::optional<std::size_t> runningStage;
        bool physicalComplete{false};
    };
    WindowsConnectionDiagnosticServiceConfiguration config;
    std::shared_ptr<IWindowsConnectionDiagnosticSessionSource> source;
    std::shared_ptr<IWindowsConnectionDiagnosticNativeApi> native;
    std::shared_ptr<IWindowsDiagnosticSteadyClock> clock;
    std::shared_ptr<IWindowsConnectionDiagnosticExecutor> executor;
    std::mutex mutex;
    std::shared_ptr<Job> job;
    bool stopping{false};

    ConnectionDiagnosticCapabilities capabilities() const noexcept
    {
        if (!source || !native || !clock || !executor || !approvedConfiguration(config)) return {};
        const auto caps = native->capabilities();
        std::uint8_t mask = 2U; // read-only current owner observation Entry
        if (caps.boundDns) mask |= 1U;
        if (caps.boundUdpEgress) mask |= 4U;
        if (caps.boundHttps204) mask |= 8U;
        return {.available = true, .supportedStageMask = mask,
            .supportedProtocolMask = ConnectionDiagnosticWireGuardMask | ConnectionDiagnosticAmneziaWireGuardMask,
            .cancellable = true};
    }

    void signalStop(const std::shared_ptr<Job>& current) noexcept
    {
        // Cancellation callbacks may signal their own event. No status lock is
        // held, no controller/session/native resource is destroyed here.
        // Per-job token prevents an old completed facade from stopping a
        // successor that reuses the same injected/native operations provider.
        current->stop.request_stop();
    }

    void terminalLocked(Job& current, const DiagnosticJobState state,
        const ConnectionDiagnosticReason reason, WindowsDiagnosticSteadyTime completed) noexcept
    {
        if (current.status.state != DiagnosticJobState::Running) return;
        completed = (std::min)(completed, current.jobDeadline);
        completed = (std::max)(completed, current.admittedAt);
        auto end = windowsDiagnosticSteadyNanoseconds(completed);
        for (const auto& stage : current.status.stages) {
            if (stage.startedSteadyNanoseconds) end = (std::max)(end, *stage.startedSteadyNanoseconds);
            if (stage.completedSteadyNanoseconds) end = (std::max)(end, *stage.completedSteadyNanoseconds);
        }
        for (auto& stage : current.status.stages) {
            if (stage.outcome == ConnectionDiagnosticOutcome::Running) {
                const auto start = *stage.startedSteadyNanoseconds;
                const auto distance = static_cast<std::uint64_t>(end) - static_cast<std::uint64_t>(start);
                const auto boundedEnd = distance > 3000000000ULL ? start + 3000000000LL : end;
                stage.outcome = state == DiagnosticJobState::TimedOut ? ConnectionDiagnosticOutcome::TimedOut
                    : ConnectionDiagnosticOutcome::Cancelled;
                stage.reason = reason; stage.completedSteadyNanoseconds = boundedEnd;
                stage.durationMilliseconds = milliseconds(start, boundedEnd);
            } else if (stage.outcome == ConnectionDiagnosticOutcome::Pending) {
                stage.outcome = ConnectionDiagnosticOutcome::Skipped; stage.reason = reason;
            }
        }
        current.status.state = state;
        current.status.completedSteadyNanoseconds = end;
        current.status.elapsedMilliseconds = milliseconds(*current.status.startedSteadyNanoseconds, end);
        current.status.draining = !current.physicalComplete;
        ++current.status.revision;
    }

    void tick(const std::shared_ptr<Job>& current) noexcept
    {
        if (!current) return;
        const auto fence = source->checkCurrent(current->actor, current->binding);
        const auto now = clock->now();
        bool stop = false;
        {
            std::scoped_lock lock(mutex);
            if (job != current || current->status.state != DiagnosticJobState::Running) return;
            if (stopping || !current->actor.alive() || (fence != WindowsDiagnosticSessionCaptureError::None &&
                    fence != WindowsDiagnosticSessionCaptureError::Busy)) {
                terminalLocked(*current, DiagnosticJobState::Invalidated,
                    stopping ? ConnectionDiagnosticReason::AgentStopping : ConnectionDiagnosticReason::SessionChanged, now);
                stop = true;
            } else if (now < current->lastObserved) {
                terminalLocked(*current, DiagnosticJobState::Invalidated, ConnectionDiagnosticReason::NativeUnavailable, current->lastObserved);
                stop = true;
            } else if (now >= current->jobDeadline || (current->runningStage && now >= current->stageDeadline)) {
                terminalLocked(*current, DiagnosticJobState::TimedOut, ConnectionDiagnosticReason::Deadline,
                    current->runningStage ? (std::min)(current->stageDeadline, current->jobDeadline) : current->jobDeadline);
                stop = true;
            } else {
                current->lastObserved = now;
                current->status.elapsedMilliseconds = milliseconds(*current->status.startedSteadyNanoseconds,
                    windowsDiagnosticSteadyNanoseconds(now));
            }
        }
        if (stop) signalStop(current);
    }

    bool beginStage(const std::shared_ptr<Job>& current, const std::size_t index) noexcept
    {
        tick(current);
        const auto fence = source->checkCurrent(current->actor, current->binding);
        const auto now = clock->now();
        bool stop = false;
        {
            std::scoped_lock lock(mutex);
            if (current->status.state != DiagnosticJobState::Running) return false;
            if (fence != WindowsDiagnosticSessionCaptureError::None || now < current->admittedAt || now >= current->jobDeadline) {
                terminalLocked(*current, DiagnosticJobState::Invalidated, ConnectionDiagnosticReason::SessionChanged, now);
                stop = true;
            } else {
                auto& stage = current->status.stages[index];
                stage.outcome = ConnectionDiagnosticOutcome::Running;
                stage.startedSteadyNanoseconds = windowsDiagnosticSteadyNanoseconds(now);
                current->lastObserved = now;
                current->runningStage = index;
                const auto nowTicks = windowsDiagnosticSteadyNanoseconds(now);
                const auto deadlineTicks = windowsDiagnosticSteadyNanoseconds(current->jobDeadline);
                current->stageDeadline = WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(
                    deadlineTicks - nowTicks <= 3000000000LL ? deadlineTicks : nowTicks + 3000000000LL));
                ++current->status.revision;
            }
        }
        if (stop) signalStop(current);
        return !stop;
    }

    WindowsDiagnosticBudget budget(const std::shared_ptr<Job>& current) noexcept
    {
        std::scoped_lock lock(mutex);
        return {.jobDeadline = current->jobDeadline, .stageDeadline = current->stageDeadline,
            .stop = current->stop.get_token()};
    }

    void finishStage(const std::shared_ptr<Job>& current, const std::size_t index,
        const WindowsDiagnosticNativeVerdict& verdict) noexcept
    {
        tick(current);
        const auto fence = source->checkCurrent(current->actor, current->binding);
        const auto completed = clock->now();
        bool stop = false;
        {
            std::scoped_lock lock(mutex);
            if (current->status.state != DiagnosticJobState::Running) return;
            if (fence != WindowsDiagnosticSessionCaptureError::None) {
                terminalLocked(*current, DiagnosticJobState::Invalidated, ConnectionDiagnosticReason::SessionChanged, completed);
                stop = true;
            } else if (completed < current->admittedAt || completed >= current->stageDeadline || completed >= current->jobDeadline) {
                terminalLocked(*current, DiagnosticJobState::TimedOut, ConnectionDiagnosticReason::Deadline,
                    (std::min)(current->stageDeadline, current->jobDeadline));
                stop = true;
            } else {
                auto& stage = current->status.stages[index];
                const auto start = *stage.startedSteadyNanoseconds;
                const auto end = windowsDiagnosticSteadyNanoseconds(completed);
                const bool measured = verdict.actuallyStarted && verdict.startedSteadyNanoseconds >= start &&
                    verdict.completedSteadyNanoseconds >= verdict.startedSteadyNanoseconds &&
                    verdict.completedSteadyNanoseconds <= end;
                const bool evidence = measured && verdict.evidence == RequiredEvidence[index];
                stage.outcome = ConnectionDiagnosticOutcome::Skipped;
                stage.reason = publicReason(verdict.reason);
                if (verdict.outcome == WindowsDiagnosticNativeOutcome::Passed && evidence &&
                    verdict.reason == WindowsDiagnosticNativeReason::None) {
                    stage.outcome = ConnectionDiagnosticOutcome::Passed; stage.reason = ConnectionDiagnosticReason::None;
                } else if (verdict.outcome == WindowsDiagnosticNativeOutcome::Failed && measured) {
                    stage.outcome = ConnectionDiagnosticOutcome::Failed;
                } else if (verdict.outcome == WindowsDiagnosticNativeOutcome::TimedOut && measured) {
                    stage.outcome = ConnectionDiagnosticOutcome::TimedOut;
                } else if (verdict.outcome == WindowsDiagnosticNativeOutcome::Cancelled) {
                    stage.outcome = ConnectionDiagnosticOutcome::Cancelled;
                }
                if (stage.outcome != ConnectionDiagnosticOutcome::Passed && stage.reason == ConnectionDiagnosticReason::None)
                    stage.reason = ConnectionDiagnosticReason::NativeUnavailable;
                if (measured) {
                    // Preserve producer stamps, not poll/service return time.
                    stage.startedSteadyNanoseconds = verdict.startedSteadyNanoseconds;
                    stage.completedSteadyNanoseconds = verdict.completedSteadyNanoseconds;
                    stage.durationMilliseconds = milliseconds(verdict.startedSteadyNanoseconds, verdict.completedSteadyNanoseconds);
                } else {
                    stage.startedSteadyNanoseconds.reset(); stage.completedSteadyNanoseconds.reset();
                    stage.durationMilliseconds = 0U;
                }
                current->runningStage.reset(); ++current->status.revision;
                current->lastObserved = completed;
            }
        }
        if (stop) signalStop(current);
    }

    WindowsDiagnosticNativeVerdict entry(const std::shared_ptr<Job>& current) noexcept
    {
        const auto start = clock->now();
        WindowsDiagnosticNativeVerdict verdict;
        const auto captured = source->capture(current->actor);
        const auto end = clock->now();
        verdict.startedSteadyNanoseconds = windowsDiagnosticSteadyNanoseconds(start);
        verdict.completedSteadyNanoseconds = windowsDiagnosticSteadyNanoseconds(end);
        if (!captured.binding || captured.error != WindowsDiagnosticSessionCaptureError::None) return verdict;
        const auto& binding = *captured.binding;
        const auto endTicks = windowsDiagnosticSteadyNanoseconds(end);
        const auto observedTicks = windowsDiagnosticSteadyNanoseconds(binding.ownerObservation.observedAt);
        if (binding.sessionEpoch != current->binding.sessionEpoch || binding.instanceHandle != current->binding.instanceHandle ||
            binding.interfaceLuid != current->binding.interfaceLuid || binding.activeGeneration != current->binding.activeGeneration ||
            binding.watchdogGeneration != current->binding.watchdogGeneration ||
            binding.actorOwner != current->binding.actorOwner || binding.authorizationEpoch != current->binding.authorizationEpoch ||
            observedTicks < 0 || endTicks < observedTicks ||
            static_cast<std::uint64_t>(endTicks) - static_cast<std::uint64_t>(observedTicks) > 3000000000ULL) return verdict;
        verdict.actuallyStarted = true;
        const auto& health = binding.ownerObservation.health;
        if (health.hardFailure || !health.engineHealthy) verdict.reason = WindowsDiagnosticNativeReason::EngineNotReady;
        else if (!health.nativeAuthenticated) verdict.reason = WindowsDiagnosticNativeReason::HandshakeStale;
        else if (!health.rxObserved) verdict.reason = WindowsDiagnosticNativeReason::PeerReceiveUnobserved;
        else {
            verdict.outcome = WindowsDiagnosticNativeOutcome::Passed; verdict.reason = WindowsDiagnosticNativeReason::None;
            verdict.evidence = WindowsDiagnosticNativeEvidence::AuthenticatedEngineHandshakePeerRx;
            return verdict;
        }
        verdict.outcome = WindowsDiagnosticNativeOutcome::Failed;
        return verdict;
    }

    void run(const std::shared_ptr<Job>& current) noexcept
    {
        try {
            WindowsDiagnosticResolvedAddresses resolved;
            std::optional<WindowsDiagnosticApprovedEndpoint> endpoint;
            bool entryPassed = false;
            for (std::size_t index = 0; index < 4; ++index) {
                if (!beginStage(current, index)) break;
                WindowsDiagnosticNativeVerdict verdict;
                if (current->binding.protocol == DiagnosticProtocol::Unsupported) {
                    verdict.reason = WindowsDiagnosticNativeReason::NativeUnavailable;
                } else if (index == 1) {
                    verdict = entry(current);
                    entryPassed = verdict.outcome == WindowsDiagnosticNativeOutcome::Passed;
                } else if (index != 0 && (!entryPassed || !endpoint || resolved.verdict.outcome != WindowsDiagnosticNativeOutcome::Passed)) {
                    verdict.reason = WindowsDiagnosticNativeReason::PrerequisiteUnavailable;
                } else {
                    const auto route = source->readRoute(current->actor, current->binding);
                    tick(current);
                    if (route.error == WindowsDiagnosticSessionCaptureError::None && route.network &&
                        route.network->bindingEpoch == current->binding.activeGeneration) {
                        const auto remaining = budget(current);
                        if (index == 0) {
                            for (const auto& candidate : config.endpoints) {
                                if (remaining.stop.stop_requested() || clock->now() >= remaining.stageDeadline) break;
                                resolved = native->resolve(*route.network, candidate, remaining);
                                verdict = resolved.verdict;
                                if (verdict.outcome == WindowsDiagnosticNativeOutcome::Passed) { endpoint = candidate; break; }
                            }
                        } else if (index == 2) verdict = native->proveEgress(*route.network, *endpoint, remaining);
                        else verdict = native->request204(*route.network, *endpoint, resolved, remaining);
                    } else verdict.reason = WindowsDiagnosticNativeReason::BindingUnproven;
                }
                finishStage(current, index, verdict);
            }
        } catch (...) {
            { std::scoped_lock lock(mutex);
                terminalLocked(*current, DiagnosticJobState::Invalidated,
                    ConnectionDiagnosticReason::NativeUnavailable, clock->now()); }
            signalStop(current);
        }
        tick(current);
        {
            std::scoped_lock lock(mutex);
            if (current->status.state == DiagnosticJobState::Running) {
                const auto completed = clock->now();
                if (completed < current->admittedAt || completed >= current->jobDeadline) {
                    terminalLocked(*current, DiagnosticJobState::TimedOut, ConnectionDiagnosticReason::Deadline,
                        current->jobDeadline);
                } else {
                    current->status.state = DiagnosticJobState::Completed;
                    current->status.completedSteadyNanoseconds = windowsDiagnosticSteadyNanoseconds(completed);
                    current->status.elapsedMilliseconds = milliseconds(*current->status.startedSteadyNanoseconds,
                        *current->status.completedSteadyNanoseconds); ++current->status.revision;
                }
            }
            if (native->drainState() == WindowsDiagnosticNativeDrainState::Quiescent) {
                current->physicalComplete = true; current->status.draining = false; ++current->status.revision;
                ProcessDiagnosticSlot.store(false, std::memory_order_release);
            } else {
                current->status.draining = true;
                // Retain this one fixed state until process exit. Never free a
                // live native callback context or admit a successor provider.
                processRetention().state = shared_from_this();
            }
        }
    }
};

WindowsConnectionDiagnosticService::WindowsConnectionDiagnosticService(
    WindowsConnectionDiagnosticServiceConfiguration config,
    std::shared_ptr<IWindowsConnectionDiagnosticSessionSource> source,
    std::shared_ptr<IWindowsConnectionDiagnosticNativeApi> native,
    std::shared_ptr<IWindowsDiagnosticSteadyClock> clock,
    std::shared_ptr<IWindowsConnectionDiagnosticExecutor> executor)
    : state_(std::make_shared<State>())
{
    state_->config = std::move(config); state_->source = std::move(source); state_->native = std::move(native);
    state_->clock = std::move(clock); state_->executor = std::move(executor);
}

WindowsConnectionDiagnosticService::~WindowsConnectionDiagnosticService() { requestShutdown(); }

ConnectionDiagnosticCapabilities WindowsConnectionDiagnosticService::capabilities() const noexcept
{
    return state_->capabilities();
}

DiagnosticStartResult WindowsConnectionDiagnosticService::start(
    const AuthenticatedDiagnosticActor& actor, OpaqueOperationId operation) noexcept
{
    AdmissionReservation reservation;
    std::shared_ptr<State::Job> current;
    bool submitted = false;
    try {
        if (!actor.alive()) return {.error = ConnectionDiagnosticError::OwnerMismatch};
        if (!isCanonicalDiagnosticId(operation)) return {.error = ConnectionDiagnosticError::InvalidRequest};
        if (!state_->capabilities().available) return {};
        const auto admittedAt = state_->clock->now();
        const auto admittedTicks = windowsDiagnosticSteadyNanoseconds(admittedAt);
        if (admittedTicks < 0 || admittedTicks > (std::numeric_limits<std::int64_t>::max)() - 15000000000LL)
            return {.error = ConnectionDiagnosticError::Unavailable};
        (void)processRetention(); // no retention allocation after admission
        {
            std::scoped_lock lock(state_->mutex);
            if (state_->stopping) return {.error = ConnectionDiagnosticError::Stopping};
            if (state_->job && state_->job->actor.sameOwner(actor) && state_->job->operation == operation)
                return {.error = ConnectionDiagnosticError::None, .status = state_->job->status};
            if (state_->job && !state_->job->physicalComplete) return {.error = ConnectionDiagnosticError::Busy};
            bool empty = false;
            if (!ProcessDiagnosticSlot.compare_exchange_strong(empty, true)) return {.error = ConnectionDiagnosticError::Busy};
            reservation.held = true;
        }
        // Reservation precedes native I/O; capture copies only in-memory owner
        // evidence under try-locks. Any failure releases this admission slot.
        const auto captured = state_->source->capture(actor);
        const auto id = state_->config.jobIdGenerator ? state_->config.jobIdGenerator() : randomJobId();
        if (!captured.binding || captured.error != WindowsDiagnosticSessionCaptureError::None || !id || !isCanonicalDiagnosticId(*id)) {
            reservation.release();
            return {.error = captured.error == WindowsDiagnosticSessionCaptureError::Busy ? ConnectionDiagnosticError::Busy
                : ConnectionDiagnosticError::Unavailable};
        }
        current = std::make_shared<State::Job>(); current->actor = actor;
        current->operation = std::move(operation); current->binding = *captured.binding;
        current->admittedAt = admittedAt; current->lastObserved = admittedAt;
        current->jobDeadline = WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(admittedTicks + 15000000000LL));
        const auto now = state_->clock->now();
        if (now < admittedAt || now >= current->jobDeadline) return {.error = ConnectionDiagnosticError::Unavailable};
        current->status.job = *id; current->status.revision = 1;
        current->status.protocol = current->binding.protocol;
        current->status.timingProvenance = ConnectionDiagnosticTimingProvenance::WindowsQpcSteadyNanoseconds;
        current->status.startedSteadyNanoseconds = windowsDiagnosticSteadyNanoseconds(current->admittedAt);
        {
            std::scoped_lock lock(state_->mutex);
            if (state_->stopping || !actor.alive()) {
                reservation.release();
                return {.error = ConnectionDiagnosticError::Stopping};
            }
            state_->job = current;
        }
        const auto state = state_;
        if (!state_->executor->submit([state, current] { state->run(current); }, [state, current] { state->tick(current); })) {
            std::scoped_lock lock(state_->mutex);
            current->physicalComplete = true;
            state_->terminalLocked(*current, DiagnosticJobState::Invalidated, ConnectionDiagnosticReason::NativeUnavailable, state_->clock->now());
            reservation.release();
            return {.error = ConnectionDiagnosticError::Unavailable};
        }
        submitted = true; reservation.transfer();
        std::scoped_lock lock(state_->mutex);
        return {.error = ConnectionDiagnosticError::None, .status = current->status};
    } catch (...) {
        if (current && !submitted) {
            std::scoped_lock lock(state_->mutex);
            current->physicalComplete = true;
            state_->terminalLocked(*current, DiagnosticJobState::Invalidated,
                ConnectionDiagnosticReason::NativeUnavailable, current->admittedAt);
        }
        return {.error = ConnectionDiagnosticError::Unavailable};
    }
}

DiagnosticPollResult WindowsConnectionDiagnosticService::poll(
    const AuthenticatedDiagnosticActor& actor, OpaqueJobId id) noexcept
{
    try {
        if (!actor.alive()) return {.error = ConnectionDiagnosticError::OwnerMismatch};
        if (!isCanonicalDiagnosticId(id)) return {.error = ConnectionDiagnosticError::InvalidRequest};
        std::shared_ptr<State::Job> current;
        { std::scoped_lock lock(state_->mutex); current = state_->job; }
        if (!current || current->status.job != id || !current->actor.sameOwner(actor)) return {.error = ConnectionDiagnosticError::NotFound};
        state_->tick(current);
        std::scoped_lock lock(state_->mutex);
        return {.error = ConnectionDiagnosticError::None, .status = current->status};
    } catch (...) { return {.error = ConnectionDiagnosticError::Unavailable}; }
}

DiagnosticCancelResult WindowsConnectionDiagnosticService::cancel(
    const AuthenticatedDiagnosticActor& actor, OpaqueJobId id) noexcept
{
    try {
        if (!actor.alive()) return {.error = ConnectionDiagnosticError::OwnerMismatch};
        if (!isCanonicalDiagnosticId(id)) return {.error = ConnectionDiagnosticError::InvalidRequest};
        std::shared_ptr<State::Job> current;
        { std::scoped_lock lock(state_->mutex);
            current = state_->job;
            if (!current || current->status.job != id || !current->actor.sameOwner(actor)) return {.error = ConnectionDiagnosticError::NotFound};
            state_->terminalLocked(*current, DiagnosticJobState::Cancelled, ConnectionDiagnosticReason::UserCancelled, state_->clock->now()); }
        state_->signalStop(current);
        std::scoped_lock lock(state_->mutex);
        return {.error = ConnectionDiagnosticError::None, .status = current->status};
    } catch (...) { return {.error = ConnectionDiagnosticError::Unavailable}; }
}

LocalAgentTunnelRouteResult WindowsConnectionDiagnosticService::diagnosticTunnelRoute(
    const AuthenticatedDiagnosticActor& actor) noexcept
{
    if (!actor.alive()) return {.error = LocalAgentError::AuthenticationRequired};
    try {
        { std::scoped_lock lock(state_->mutex); if (state_->stopping) return {.error = LocalAgentError::Unavailable}; }
        if (!state_->source) return {.error = LocalAgentError::CapabilityUnavailable};
        const auto captured = state_->source->capture(actor);
        if (!captured.binding || captured.error != WindowsDiagnosticSessionCaptureError::None ||
            !vpnAdapterReady(captured.binding->ownerObservation.health)) return {.error = LocalAgentError::Unavailable};
        const auto route = state_->source->readRoute(actor, *captured.binding);
        if (route.error != WindowsDiagnosticSessionCaptureError::None || !route.route || !actor.alive() ||
            state_->source->checkCurrent(actor, *captured.binding) != WindowsDiagnosticSessionCaptureError::None)
            return {.error = LocalAgentError::Unavailable};
        return {.route = route.route};
    } catch (...) { return {.error = LocalAgentError::Unavailable}; }
}

void WindowsConnectionDiagnosticService::requestShutdown() noexcept
{
    try {
        std::shared_ptr<State::Job> current;
        { std::scoped_lock lock(state_->mutex);
            state_->stopping = true; current = state_->job;
            if (current) state_->terminalLocked(*current, DiagnosticJobState::Invalidated,
                ConnectionDiagnosticReason::AgentStopping, state_->clock->now()); }
        if (current && state_->native) state_->signalStop(current);
    } catch (...) { }
}

} // namespace devour::agent

#endif
