#pragma once

#include "failover/IMultiTunnelAgent.h"
#include "failover/IVpnAgent.h"
#include "failover/SingleTunnelAgentAdapter.h"
#include "diagnostics/DiagnosticSpan.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QEvent>
#include <QMetaObject>
#include <QThread>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <utility>

namespace devour::app {

// Every call into the VPN service crosses a named pipe and can take seconds:
// the service creates the adapter, installs its guard and, when a candidate
// fails, the controller immediately tries the next one. Made on the UI thread
// that froze the whole window on Start. Here each call runs on a persistent
// worker thread while the UI thread keeps running its event loop - user input
// included, so Cancel can be pressed while an attempt runs. Nothing re-enters
// the controller underneath a call: ApplicationController queues every
// command that arrives while agentCallInFlight() is true and its timers leave
// it alone meanwhile; a queued cancel is checked as soon as the call returns.
// Calls are serialised: the pipe client is never used by two threads at once.
namespace detail {
inline std::atomic<int> agentCallsInFlight{0};
inline std::mutex agentCallMutex;
inline std::atomic<unsigned> primaryProofWaiters{0U};

// Constructed while composing the controller/adapter, before Start. The
// independent observer cannot occupy the Stop worker or nest a UI event loop
// underneath Connect. Ordinary calls retain their existing serialization.
class ResponsiveWorker final {
public:
    ResponsiveWorker()
    {
        std::promise<void> started;
        auto ready = started.get_future();
        worker_ = std::thread([this, &started] {
            started.set_value();
            for (;;) {
                std::packaged_task<void()> task;
                {
                    std::unique_lock lock(mutex_);
                    changed_.wait(lock, [this] { return stopping_ || !tasks_.empty(); });
                    if (tasks_.empty()) return;
                    task = std::move(tasks_.front()); tasks_.pop_front();
                }
                task();
            }
        });
        ready.get();
    }
    ~ResponsiveWorker()
    {
        { const std::lock_guard lock(mutex_); stopping_ = true; }
        changed_.notify_one();
        worker_.join();
    }
    void enqueue(std::packaged_task<void()> task)
    {
        { const std::lock_guard lock(mutex_); tasks_.push_back(std::move(task)); }
        changed_.notify_one();
    }
private:
    std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<std::packaged_task<void()>> tasks_;
    bool stopping_{false};
    std::thread worker_;
};

struct ResponsiveWorkers final {
    ResponsiveWorker ordinary;
    ResponsiveWorker cancellation;
    ResponsiveWorker observation;
    ResponsiveWorker admission;
};
inline ResponsiveWorkers& responsiveWorkers()
{
    static ResponsiveWorkers workers;
    return workers;
}

// A call answered without a service request, such as a cached health read,
// repeats every second. Its timings only matter when it kept the user waiting.
[[nodiscard]] inline bool responsiveDetailWanted(const diagnostics::RequestTrace& trace,
    const diagnostics::SpanClock::time_point ended) noexcept
{
    const bool requested = trace.correlation != 0U || trace.correlationHigh != 0U;
    return trace.detail && (requested || ended - trace.started >= std::chrono::milliseconds(250));
}

// A completed service call must resume its continuation before ordinary
// queued metadata callbacks can start another serial-pipe operation. User
// Stop remains visible through the existing queued-command/cancel fences.
class ResponsiveCompletion final : public QObject {
public:
    ResponsiveCompletion(QEventLoop& loop, diagnostics::RequestTrace trace)
        : loop_(loop), trace_(trace) { }
    void post(const diagnostics::RequestTrace trace)
    {
        posted_ = diagnostics::SpanClock::now(); trace_ = trace;
        QCoreApplication::postEvent(this, new QEvent(QEvent::User), Qt::HighEventPriority);
    }
protected:
    bool event(QEvent* event) override
    {
        if (event->type() != QEvent::User) return QObject::event(event);
        if (responsiveDetailWanted(trace_, diagnostics::SpanClock::now()))
            diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
                diagnostics::SpanPhase::ResponsiveCompletion, trace_, posted_, diagnostics::SpanClock::now());
        loop_.quit();
        return true;
    }
private:
    QEventLoop& loop_;
    diagnostics::RequestTrace trace_;
    diagnostics::SpanClock::time_point posted_{};
};
} // namespace detail

[[nodiscard]] inline bool primaryProofHasPriority() noexcept
{ return detail::primaryProofWaiters.load(std::memory_order_acquire) != 0U; }

[[nodiscard]] inline bool agentCallInFlight() noexcept
{
    return detail::agentCallsInFlight.load() > 0;
}

template <typename Call>
auto runResponsiveCall(Call&& call, const bool serialize,
    detail::ResponsiveWorker* independentWorker = nullptr) -> std::invoke_result_t<Call&>
{
    using Result = std::invoke_result_t<Call&>;
    const auto parentTrace = diagnostics::currentRequestTrace;
    const auto parentPurpose = diagnostics::currentRequestPurpose;
    const auto parentDeadline = diagnostics::currentRequestDeadline;
    auto trace = parentTrace;
    const auto enqueued = diagnostics::SpanClock::now();
    QCoreApplication* const application = QCoreApplication::instance();
    if (application == nullptr ||
        QThread::currentThread() != application->thread()) {
        if (!serialize) return call();
        const std::lock_guard lock(detail::agentCallMutex);
        return call();
    }
    detail::agentCallsInFlight.fetch_add(1);
    struct InFlight {
        ~InFlight() { detail::agentCallsInFlight.fetch_sub(1); }
    } inFlight;
    diagnostics::SpanClock::time_point workerStarted{}, mutexWaiting{}, mutexAcquired{}, rpcEnded{};
    std::packaged_task<Result()> task([&]() -> Result {
        const diagnostics::RequestTraceScope traceScope(parentTrace);
        const diagnostics::RequestPurposeScope purposeScope(parentPurpose);
        const diagnostics::RequestDeadlineScope deadlineScope(parentDeadline);
        const diagnostics::RequestTraceCaptureScope traceCapture(trace);
        workerStarted = diagnostics::SpanClock::now();
        std::unique_lock<std::mutex> lock(detail::agentCallMutex, std::defer_lock);
        mutexWaiting = diagnostics::SpanClock::now();
        if (serialize) lock.lock();
        mutexAcquired = diagnostics::SpanClock::now();
        struct RpcEnd {
            diagnostics::SpanClock::time_point& ended;
            ~RpcEnd() { ended = diagnostics::SpanClock::now(); }
        } rpcEnd{rpcEnded};
        return call();
    });
    auto result = task.get_future();
    QEventLoop loop;
    detail::ResponsiveCompletion completion(loop, trace);
    std::packaged_task<void()> execution([&task, &completion, &trace, enqueued] {
        task();
        // Wrapper elapsed time begins at enqueue, while the random UUID and
        // command identify the first transport request that retained detail.
        trace.started = enqueued;
        completion.post(trace);
    });
    auto finished = execution.get_future();
    auto& workers = detail::responsiveWorkers();
    auto& worker = serialize ? workers.ordinary
        : independentWorker ? *independentWorker : workers.cancellation;
    worker.enqueue(std::move(execution));
    const auto scheduled = diagnostics::SpanClock::now();
    // Event callbacks can throw while the worker still owns the call's references.
    std::exception_ptr loopException;
    try {
        loop.exec();
    } catch (...) {
        loopException = std::current_exception();
    }
    const auto exited = diagnostics::SpanClock::now();
    // Also finish posting before destroying stack-owned completion/trace,
    // including when an event callback throws out of the nested event loop.
    finished.get();
    if (detail::responsiveDetailWanted(trace, exited)) {
        diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
            diagnostics::SpanPhase::ResponsiveEnqueue, trace, enqueued, scheduled);
        diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
            diagnostics::SpanPhase::ResponsiveWorkerStart, trace, enqueued, workerStarted);
        diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
            diagnostics::SpanPhase::ResponsiveMutexWait, trace, mutexWaiting, mutexAcquired);
        diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
            diagnostics::SpanPhase::ResponsiveRpc, trace, mutexAcquired, rpcEnded);
        diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
            diagnostics::SpanPhase::ResponsiveLoopExit, trace, exited, diagnostics::SpanClock::now());
    }
    if (loopException) {
        std::rethrow_exception(loopException);
    }
    return result.get();
}

template <typename Call>
auto runAgentCall(Call&& call) -> std::invoke_result_t<Call&>
{ return runResponsiveCall(std::forward<Call>(call), true); }

// The authenticated CancelConnect lane has its own synchronization and a
// two-second transport budget. Waiting on the tunnel mutex would defeat it.
template <typename Call>
auto runAgentCancellation(Call&& call) -> std::invoke_result_t<Call&>
{ return runResponsiveCall(std::forward<Call>(call), false); }

// Unlike the shared worker, this operation owns everything it captures.
// When its deadline expires, no worker can keep the nested Qt loop alive.
template <typename Result>
Result runAgentCancellationUntil(std::function<Result()> call,
    const std::chrono::steady_clock::time_point deadline)
{
    using namespace std::chrono_literals;
    if (std::chrono::steady_clock::now() >= deadline) return {};
    std::packaged_task<Result()> task(std::move(call));
    auto result = task.get_future();
    std::thread(std::move(task)).detach();

    QEventLoop loop;
    QTimer check;
    check.setTimerType(Qt::PreciseTimer);
    QObject::connect(&check, &QTimer::timeout, &loop, [&] {
        if (result.wait_for(0ms) == std::future_status::ready ||
            std::chrono::steady_clock::now() >= deadline) loop.quit();
    });
    if (result.wait_for(0ms) != std::future_status::ready) {
        check.start(10);
        loop.exec();
    }
    if (std::chrono::steady_clock::now() < deadline &&
        result.wait_for(0ms) == std::future_status::ready) return result.get();
    return {};
}

// Baseline/next-candidate proof is mandatory, but it cannot queue ahead of a
// user's Stop merely because its independent status transport is slow.
template <typename Call>
auto runAgentAdmission(Call&& call) -> std::invoke_result_t<Call&>
{ return runResponsiveCall(std::forward<Call>(call), false, &detail::responsiveWorkers().admission); }

// The controller's view of the service, with every pipe-crossing call moved
// off the UI thread. Local reads go straight to the adapter, except while a
// call is in flight: the worker may be changing that state then, so the UI
// (QML re-reading properties during the call's event loop) gets the snapshot
// taken on the UI thread after the previous call.
class ResponsiveTunnelAgent final : public failover::IMultiTunnelAgent {
public:
    explicit ResponsiveTunnelAgent(failover::IVpnAgent& agent)
        : fallback_(dynamic_cast<failover::IMultiTunnelAgent*>(&agent) == nullptr
              ? std::make_unique<failover::SingleTunnelAgentAdapter>(agent)
              : nullptr)
        , inner_(fallback_ ? static_cast<failover::IMultiTunnelAgent*>(fallback_.get())
                           : dynamic_cast<failover::IMultiTunnelAgent*>(&agent))
    {
        (void)detail::responsiveWorkers();
        refreshView();
    }

    [[nodiscard]] failover::TunnelAgentCapabilities capabilities() const override
    {
        return runAgentCall([this, limit = healthOrStandbyDeadline()] {
            const diagnostics::RequestDeadlineScope deadline(limit);
            return inner_->capabilities();
        });
    }

    [[nodiscard]] failover::CandidatePreference candidatePreference(
        const failover::Candidate& candidate) const override
    {
        return inner_->candidatePreference(candidate);
    }

    [[nodiscard]] failover::TunnelPrepareResult prepare(
        const failover::Candidate& candidate) override
    {
        return call([this, &candidate] { return inner_->prepare(candidate); });
    }

    [[nodiscard]] failover::TunnelPrepareResult prepareForRecovery(
        const failover::Candidate& candidate) override
    {
        return call([this, &candidate] {
            const diagnostics::RequestPurposeScope purpose(diagnostics::RecoveryRequestPurpose);
            return inner_->prepareForRecovery(candidate);
        });
    }

    [[nodiscard]] failover::StandbySupportStatus standbySupport(
        const failover::Candidate& candidate) const override
    {
        return runAgentCall([this, &candidate, limit = healthOrStandbyDeadline()] {
            const diagnostics::RequestDeadlineScope deadline(limit);
            return inner_->standbySupport(candidate);
        });
    }

    [[nodiscard]] failover::TunnelPrepareResult prepareStandby(
        const failover::Candidate& candidate) override
    {
        return callBounded([this, &candidate] { return inner_->prepareStandby(candidate); });
    }

    [[nodiscard]] failover::ServiceStandbyDiscovery discoverServiceStandby() override
    {
        return callBounded([this] { return inner_->discoverServiceStandby(); });
    }

    [[nodiscard]] failover::TunnelPromotionResult promoteStandby(
        const failover::TunnelHandle expectedActiveHandle,
        const failover::TunnelHandle reserveHandle) override
    {
        return call([this, expectedActiveHandle, reserveHandle] {
            return inner_->promoteStandby(expectedActiveHandle, reserveHandle);
        });
    }

    [[nodiscard]] bool activate(const failover::TunnelHandle handle) override
    {
        // The local pipe bridge has already activated the native session in
        // prepare. Its handle bookkeeping needs no second worker/GUI round
        // trip. Opt-in is an immediate local verdict, never capability IPC;
        // in-flight calls and the ordinary mutation mutex still fence it.
        auto* const application = QCoreApplication::instance();
        if (application && QThread::currentThread() == application->thread() && !agentCallInFlight()) {
            std::unique_lock lock(detail::agentCallMutex, std::try_to_lock);
            if (lock.owns_lock()) {
                if (const auto local = inner_->tryActivateLocally(handle)) {
                    refreshView();
                    return *local;
                }
            }
        }
        return call([this, handle] { return inner_->activate(handle); });
    }

    void drain(const failover::TunnelHandle handle) override
    {
        call([this, handle] { inner_->drain(handle); });
    }

    void destroy(const failover::TunnelHandle handle) override
    {
        call([this, handle] { inner_->destroy(handle); });
    }

    [[nodiscard]] bool destroyForRecovery(const failover::TunnelHandle handle) override
    {
        return call([this, handle, limit = diagnostics::SpanClock::now() + std::chrono::seconds(5)] {
            const diagnostics::RequestPurposeScope purpose(diagnostics::RecoveryRequestPurpose);
            const diagnostics::RequestDeadlineScope deadline(limit);
            return inner_->destroyForRecovery(handle);
        });
    }

    [[nodiscard]] bool dropStandby(const failover::TunnelHandle handle) override
    {
        return callBounded([this, handle] { return inner_->dropStandby(handle); });
    }

    [[nodiscard]] failover::HealthSnapshot health(
        const failover::TunnelHandle handle) override
    {
        return callBounded([this, handle] {
            const diagnostics::RequestPurposeScope purpose(primaryProofHasPriority() ? 2U : 0U);
            return inner_->health(handle);
        });
    }

    void requestStandbyEgressProof(const failover::TunnelHandle handle) override
    {
        callBounded([this, handle] { inner_->requestStandbyEgressProof(handle); });
    }

    [[nodiscard]] failover::PathState pathState(
        const failover::TunnelHandle handle) const override
    {
        if (!agentCallInFlight()) {
            return inner_->pathState(handle);
        }
        const auto found = std::ranges::find(
            view_.tunnels, handle, &failover::TunnelDescriptor::handle);
        return found == view_.tunnels.end() ? failover::PathState::Stopped
                                            : found->state;
    }

    [[nodiscard]] std::vector<failover::TunnelDescriptor> tunnels() const override
    {
        return agentCallInFlight() ? view_.tunnels : inner_->tunnels();
    }

    [[nodiscard]] std::optional<failover::TunnelHandle> activeTunnel() const override
    {
        return agentCallInFlight() ? view_.activeTunnel : inner_->activeTunnel();
    }

    void enableKillSwitch() override
    {
        call([this] { inner_->enableKillSwitch(); });
    }

    [[nodiscard]] bool adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState) override
    {
        if (agentCallInFlight()) return false;
        const bool adopted = inner_->adoptServiceOwnedCleanup(retainPrimary, protectedState);
        if (adopted) refreshView();
        return adopted;
    }

    void disableKillSwitch() override
    {
        call([this] { inner_->disableKillSwitch(); });
    }

    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return agentCallInFlight() ? view_.killSwitchEnabled
                                   : inner_->isKillSwitchEnabled();
    }

private:
    static diagnostics::SpanClock::time_point healthOrStandbyDeadline() noexcept
    {
        // These calls observe cached native health or admit standby work.
        // The service runs reserve engine creation in its background worker.
        return diagnostics::SpanClock::now() + std::chrono::seconds(3);
    }

    struct View {
        std::vector<failover::TunnelDescriptor> tunnels;
        std::optional<failover::TunnelHandle> activeTunnel;
        bool killSwitchEnabled{false};
    };

    // Only ever called on the calling (UI) thread once no call of ours runs.
    void refreshView()
    {
        if (agentCallInFlight()) {
            return;
        }
        view_ = {
            .tunnels = inner_->tunnels(),
            .activeTunnel = inner_->activeTunnel(),
            .killSwitchEnabled = inner_->isKillSwitchEnabled(),
        };
    }

    template <typename Call>
    auto call(Call&& work) -> std::invoke_result_t<Call&>
    {
        if constexpr (std::is_void_v<std::invoke_result_t<Call&>>) {
            runAgentCall(std::forward<Call>(work));
            refreshView();
        } else {
            auto result = runAgentCall(std::forward<Call>(work));
            refreshView();
            return result;
        }
    }

    template <typename Call>
    auto callBounded(Call&& work) -> std::invoke_result_t<Call&>
    {
        return call([&work, limit = healthOrStandbyDeadline()] {
            const diagnostics::RequestDeadlineScope deadline(limit);
            return work();
        });
    }

    std::unique_ptr<failover::SingleTunnelAgentAdapter> fallback_;
    failover::IMultiTunnelAgent* inner_{nullptr};
    View view_;
};

} // namespace devour::app
