#include "ResponsiveTunnelAgent.h"

#include <QAbstractEventDispatcher>
#include <QCoreApplication>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <future>
#include <iostream>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::failover::AgentConnectResult;
using devour::failover::Candidate;
using devour::failover::HealthSnapshot;
using devour::failover::InvalidTunnelHandle;
using devour::failover::PathState;
using devour::failover::StandbySupportStatus;
using devour::failover::StandbyUnavailableReason;
using devour::failover::TunnelAgentCapabilities;
using devour::failover::TunnelDescriptor;
using devour::failover::TunnelHandle;
using devour::failover::TunnelPrepareResult;
using devour::failover::TunnelPromotionResult;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] Candidate candidate(
    std::string id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
{
    return {
        .id = std::move(id),
        .entryCode = "enx_01",
        .protocol = "wg_adaptive",
        .priority = 0,
        .faultDomain = "enx_01",
    };
}

class BlockingMultiAgent final
    : public devour::failover::IVpnAgent,
      public devour::failover::IMultiTunnelAgent {
public:
    [[nodiscard]] TunnelAgentCapabilities capabilities() const override
    {
        ++capabilityCalls;
        return {
            .supportsWarmStandby = true,
            .supportsDrain = false,
            .supportsStableInnerIdentity = false,
            .maximumConcurrentTunnels = 2U,
            .supportsMakeBeforeBreak = true,
        };
    }

    [[nodiscard]] TunnelPrepareResult prepare(
        const Candidate& next) override
    {
        preparedCandidates.push_back(next.id);
        {
            const std::lock_guard lock(mutex_);
            prepareEntered_ = true;
        }
        entered_.notify_all();
        std::unique_lock lock(mutex_);
        released_.wait(lock, [this] { return prepareReleased_; });
        tunnels_.push_back({
            .handle = 42U,
            .candidateId = next.id,
            .state = PathState::Ready,
        });
        return TunnelPrepareResult::success(42U);
    }

    [[nodiscard]] StandbySupportStatus standbySupport(
        const Candidate&) const override
    {
        ++standbySupportCalls;
        return {
            .supported = true,
            .reason = StandbyUnavailableReason::None,
        };
    }

    [[nodiscard]] TunnelPrepareResult prepareStandby(
        const Candidate& next) override
    {
        standbyCandidates.push_back(next.id);
        tunnels_.push_back({
            .handle = 9U,
            .candidateId = next.id,
            .state = PathState::Ready,
        });
        return TunnelPrepareResult::success(9U);
    }

    [[nodiscard]] TunnelPromotionResult promoteStandby(
        const TunnelHandle expectedActiveHandle,
        const TunnelHandle reserveHandle) override
    {
        promotedPairs.push_back({expectedActiveHandle, reserveHandle});
        active_ = reserveHandle;
        for (auto& tunnel : tunnels_) {
            if (tunnel.handle == expectedActiveHandle) {
                tunnel.state = PathState::Stopped;
            } else if (tunnel.handle == reserveHandle) {
                tunnel.state = PathState::Active;
            }
        }
        return {
            .promoted = true,
            .oldActiveRetained = false,
            .protectedTerminal = false,
        };
    }

    [[nodiscard]] bool activate(const TunnelHandle handle) override
    {
        ++activateCalls;
        activationThread = std::this_thread::get_id();
        active_ = handle;
        return true;
    }

    [[nodiscard]] std::optional<bool> tryActivateLocally(const TunnelHandle handle) override
    {
        ++localActivationAttempts;
        return localActivation ? std::optional<bool>{activate(handle)} : std::nullopt;
    }

    void drain(const TunnelHandle handle) override
    {
        drained.push_back(handle);
    }

    void destroy(const TunnelHandle handle) override
    {
        destroyed.push_back(handle);
        std::erase_if(tunnels_, [handle](const TunnelDescriptor& tunnel) {
            return tunnel.handle == handle;
        });
        if (active_ == handle) {
            active_.reset();
        }
    }

    [[nodiscard]] bool destroyForRecovery(const TunnelHandle handle) override
    {
        recoveryDeadline = devour::diagnostics::currentRequestDeadline;
        recoveryPurpose = devour::diagnostics::currentRequestPurpose;
        destroy(handle);
        return true;
    }

    devour::diagnostics::SpanClock::time_point recoveryDeadline{};
    std::uint64_t recoveryPurpose{0U};

    [[nodiscard]] bool dropStandby(const TunnelHandle handle) override
    {
        droppedStandby.push_back(handle);
        destroy(handle);
        return true;
    }

    [[nodiscard]] HealthSnapshot health(const TunnelHandle handle) override
    {
        healthHandles.push_back(handle);
        healthThread = std::this_thread::get_id();
        return HealthSnapshot::online();
    }

    [[nodiscard]] PathState pathState(const TunnelHandle handle) const override
    {
        const auto found = std::ranges::find(
            tunnels_, handle, &TunnelDescriptor::handle);
        return found == tunnels_.end() ? PathState::Stopped : found->state;
    }

    [[nodiscard]] std::vector<TunnelDescriptor> tunnels() const override
    {
        return tunnels_;
    }

    [[nodiscard]] std::optional<TunnelHandle> activeTunnel() const override
    {
        return active_;
    }

    void enableKillSwitch() override { killSwitchEnabled_ = true; }
    void disableKillSwitch() override { killSwitchEnabled_ = false; }
    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return killSwitchEnabled_;
    }

    [[nodiscard]] AgentConnectResult connect(
        const Candidate& next) override
    {
        return prepare(next).prepared()
            ? AgentConnectResult::success()
            : AgentConnectResult::failure("prepare_failed");
    }

    void disconnect() override
    {
        tunnels_.clear();
        active_.reset();
    }

    [[nodiscard]] HealthSnapshot health() override
    {
        return HealthSnapshot::online();
    }

    [[nodiscard]] bool prepareEntered() const
    {
        const std::lock_guard lock(mutex_);
        return prepareEntered_;
    }

    void releasePrepare()
    {
        {
            const std::lock_guard lock(mutex_);
            prepareReleased_ = true;
        }
        released_.notify_all();
    }

    mutable std::size_t capabilityCalls{0U};
    mutable std::size_t standbySupportCalls{0U};
    std::size_t activateCalls{0U};
    bool localActivation{false};
    std::size_t localActivationAttempts{0U};
    std::thread::id activationThread{}, healthThread{};
    std::vector<std::string> preparedCandidates;
    std::vector<std::string> standbyCandidates;
    std::vector<std::pair<TunnelHandle, TunnelHandle>> promotedPairs;
    std::vector<TunnelHandle> drained;
    std::vector<TunnelHandle> destroyed;
    std::vector<TunnelHandle> droppedStandby;
    std::vector<TunnelHandle> healthHandles;

private:
    mutable std::mutex mutex_;
    std::condition_variable entered_;
    std::condition_variable released_;
    bool prepareEntered_{false};
    bool prepareReleased_{false};
    std::vector<TunnelDescriptor> tunnels_{
        TunnelDescriptor{
            .handle = 7U,
            .candidateId = "active",
            .state = PathState::Active,
        },
    };
    std::optional<TunnelHandle> active_{7U};
    bool killSwitchEnabled_{true};
};

class LegacyOnlyAgent final : public devour::failover::IVpnAgent {
public:
    void enableKillSwitch() override { killSwitchEnabled = true; }
    void disableKillSwitch() override { killSwitchEnabled = false; }
    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return killSwitchEnabled;
    }

    [[nodiscard]] AgentConnectResult connect(
        const Candidate& next) override
    {
        ++connectCalls;
        connectedCandidate = next.id;
        return AgentConnectResult::success();
    }

    void disconnect() override
    {
        ++disconnectCalls;
        connectedCandidate.reset();
    }

    [[nodiscard]] HealthSnapshot health() override
    {
        return HealthSnapshot::online();
    }

    bool killSwitchEnabled{false};
    int connectCalls{0};
    int disconnectCalls{0};
    std::optional<std::string> connectedCandidate;
};

void cachedStatusReadsDuringBlockedPrepare()
{
    BlockingMultiAgent inner;
    devour::app::ResponsiveTunnelAgent agent(inner);

    bool probeRan = false;
    bool cancellationObserved = false;
    std::function<void()> probe;
    probe = [&] {
        if (!inner.prepareEntered()) {
            QTimer::singleShot(1, QCoreApplication::instance(), probe);
            return;
        }
        probeRan = true;
        cancellationObserved = true;
        expect(devour::app::agentCallInFlight(),
            "prepare call was not marked in-flight");
        expect(agent.activeTunnel() == std::optional<TunnelHandle>{7U},
            "active tunnel snapshot was not available during prepare");
        expect(agent.pathState(7U) == PathState::Active,
            "active path state did not use the cached snapshot");
        const auto visible = agent.tunnels();
        expect(visible.size() == 1U && visible.front().handle == 7U,
            "tunnel list did not use the cached snapshot");
        expect(agent.isKillSwitchEnabled(),
            "kill-switch state did not use the cached snapshot");
        inner.releasePrepare();
    };
    QTimer::singleShot(1, QCoreApplication::instance(), probe);

    const auto prepared = agent.prepare(candidate("reserve"));
    expect(prepared.prepared() && prepared.handle == 42U,
        "blocked prepare did not complete after release");
    expect(probeRan && cancellationObserved,
        "Qt event loop did not run cancellation/status work during prepare");
    expect(!devour::app::agentCallInFlight(),
        "prepare call remained marked in-flight after completion");
}

void forwardsNativeMultiTunnelOperations()
{
    BlockingMultiAgent inner;
    devour::app::ResponsiveTunnelAgent agent(inner);

    expect(agent.capabilities().supportsWarmStandby &&
            agent.capabilities().supportsMakeBeforeBreak,
        "native multi capabilities were not forwarded");
    expect(agent.standbySupport(candidate()).supported,
        "standbySupport was not forwarded");
    const auto reserve = agent.prepareStandby(candidate("reserve"));
    expect(reserve.prepared() && reserve.handle == 9U,
        "prepareStandby was not forwarded");
    const auto promoted = agent.promoteStandby(7U, 9U);
    expect(promoted.promoted && inner.promotedPairs.size() == 1U &&
            inner.promotedPairs.front() == std::pair<TunnelHandle, TunnelHandle>{7U, 9U},
        "promoteStandby was not forwarded with exact handles");
    agent.destroy(7U);
    expect(!inner.destroyed.empty() && inner.destroyed.back() == 7U,
        "retired handle destroy was not delegated exactly");
    expect(agent.dropStandby(9U) && !inner.droppedStandby.empty() &&
            inner.droppedStandby.back() == 9U,
        "dropStandby was not forwarded");
}

void legacyAgentUsesSingleTunnelFallback()
{
    LegacyOnlyAgent inner;
    devour::app::ResponsiveTunnelAgent agent(inner);

    const auto capabilities = agent.capabilities();
    expect(!capabilities.supportsWarmStandby &&
            !capabilities.supportsMakeBeforeBreak &&
            capabilities.maximumConcurrentTunnels == 1U,
        "legacy fallback advertised multi-tunnel support");

    agent.enableKillSwitch();
    expect(inner.killSwitchEnabled && agent.isKillSwitchEnabled(),
        "fallback did not forward kill-switch enable");

    const auto prepared = agent.prepare(candidate("primary"));
    expect(prepared.prepared() && inner.connectCalls == 1 &&
            inner.connectedCandidate == std::optional<std::string>{"primary"},
        "legacy fallback did not prepare through connect");
    expect(agent.activeTunnel() == std::optional<TunnelHandle>{prepared.handle},
        "legacy fallback did not expose the single active handle");

    const auto second = agent.prepare(candidate("second"));
    expect(!second.prepared() &&
            second.errorCode == "concurrent_tunnels_unsupported" &&
            inner.connectCalls == 1,
        "legacy fallback allowed a second concurrent prepare");

    agent.destroy(prepared.handle);
    expect(inner.disconnectCalls == 1 && !inner.connectedCandidate.has_value(),
        "legacy fallback destroy did not disconnect once");
}

void nestedResponsiveCallsRemainSerialized()
{
    std::promise<void> outerEntered;
    auto outerEnteredFuture = outerEntered.get_future();
    std::promise<void> releaseOuter;
    auto releaseOuterFuture = releaseOuter.get_future();
    std::atomic<bool> outerFinished{false};
    bool nestedRan = false;
    bool nestedSawOuterFinished = false;
    bool nestedSawBothCalls = false;
    bool outerStillInFlight = false;
    int nestedResult = 0;
    QTimer::singleShot(0, QCoreApplication::instance(), [&] {
        outerEnteredFuture.wait();
        releaseOuter.set_value();
        nestedResult = devour::app::runAgentCall([&] {
            nestedSawOuterFinished = outerFinished.load();
            nestedSawBothCalls = devour::app::detail::agentCallsInFlight.load() == 2;
            return 23;
        });
        nestedRan = true;
        outerStillInFlight = devour::app::agentCallInFlight();
    });

    const auto outerResult = devour::app::runAgentCall([&] {
        outerEntered.set_value();
        releaseOuterFuture.wait();
        outerFinished.store(true);
        return 17;
    });
    expect(outerResult == 17 && nestedRan && nestedResult == 23,
        "nested event loop did not complete both responsive calls");
    expect(nestedSawOuterFinished && nestedSawBothCalls && outerStillInFlight,
        "nested responsive call lost serialization or in-flight accounting");
    expect(!devour::app::agentCallInFlight(),
        "nested calls remained marked in-flight after completion");
}

void workerExceptionPropagatesAfterJoin()
{
    const auto callingThread = std::this_thread::get_id();
    bool workerRan = false;
    bool propagated = false;
    try {
        devour::app::runAgentCall([&] {
            workerRan = std::this_thread::get_id() != callingThread;
            throw std::runtime_error("worker_failure");
        });
    } catch (const std::runtime_error& error) {
        propagated = std::string(error.what()) == "worker_failure";
    }
    expect(workerRan && propagated,
        "worker exception was not propagated to the calling thread");
    expect(!devour::app::agentCallInFlight(),
        "throwing worker remained marked in-flight");
    expect(devour::app::runAgentCall([] { return 31; }) == 31,
        "worker exception left the serialization mutex locked");
}

void callbackExceptionJoinsWorkerBeforePropagation()
{
    auto* const application = QCoreApplication::instance();
    auto* const dispatcher = QAbstractEventDispatcher::instance(application->thread());
    expect(dispatcher != nullptr, "application event dispatcher was missing");
    std::promise<void> releaseWorker;
    auto releaseWorkerFuture = releaseWorker.get_future();
    std::atomic<bool> workerFinished{false};
    bool callbackRan = false;
    bool propagated = false;
    QMetaObject::Connection connection;
    // Keep the throwing callback on the C++ event-loop stack, outside native callbacks.
    connection = QObject::connect(dispatcher, &QAbstractEventDispatcher::awake,
        application, [&] {
            QObject::disconnect(connection);
            callbackRan = true;
            releaseWorker.set_value();
            throw std::runtime_error("callback_failure");
        }, Qt::DirectConnection);
    try {
        devour::app::runAgentCall([&] {
            releaseWorkerFuture.wait();
            workerFinished.store(true);
        });
    } catch (const std::runtime_error& error) {
        propagated = std::string(error.what()) == "callback_failure";
    }
    QObject::disconnect(connection);
    expect(callbackRan && propagated && workerFinished.load(),
        "event callback exception escaped before the worker completed");
    expect(!devour::app::agentCallInFlight(),
        "callback exception left the call marked in-flight");
    expect(devour::app::runAgentCall([] { return 37; }) == 37,
        "responsive calls did not recover after an event callback exception");
}

void completedContinuationPrecedesQueuedOptionalCallbacks()
{
    QEventLoop loop;
    devour::app::detail::ResponsiveCompletion completion(loop, {});
    QObject optional;
    unsigned callbacks = 0U;
    bool optionalRanBeforeCompletion = false;
    for (unsigned index = 0U; index < 20U; ++index)
        QMetaObject::invokeMethod(&optional, [&] {
            ++callbacks;
            optionalRanBeforeCompletion = optionalRanBeforeCompletion || loop.isRunning();
        }, Qt::QueuedConnection);
    completion.post({});
    loop.exec();
    QCoreApplication::processEvents();
    expect(callbacks == 20U && !optionalRanBeforeCompletion,
        "completed service continuation remained behind ordinary queued optional work");
}

void workerTracePurposeAndCaptureStayScopedAcrossExceptions()
{
    using namespace devour::diagnostics;
    const auto trace = requestTrace("11111111-1111-4111-8111-111111111111", 3U);
    RequestTrace outerCapture;
    const RequestTraceCaptureScope outer(outerCapture);
    const RequestTraceScope parent(trace);
    const RequestPurposeScope purpose(2U);
    bool workerScopeCorrect = false;
    try {
        devour::app::runAgentCall([&] {
            workerScopeCorrect = currentRequestTrace.correlation == trace.correlation &&
                currentRequestTrace.correlationHigh == trace.correlationHigh && currentRequestPurpose == 2U &&
                requestTraceCapture != &outerCapture;
            throw std::runtime_error("trace-worker-failure");
        });
    } catch (const std::runtime_error&) { }
    expect(workerScopeCorrect && currentRequestTrace.correlation == trace.correlation &&
        currentRequestPurpose == 2U && requestTraceCapture == &outerCapture && outerCapture.correlation == 0U,
        "worker lost request context or leaked its capture/purpose into the caller on exception");
    RequestTrace captured;
    {
        const RequestTraceCaptureScope capture(captured);
        captureRequestTrace(trace);
        captureRequestTrace(requestTrace("22222222-2222-4222-8222-222222222222", 34U));
    }
    expect(captured.command == 3U && captured.correlation == trace.correlation && requestTraceCapture == &outerCapture,
        "first actual transport request correlation was overwritten by a later nested call");
    RequestTrace poll;
    {
        const RequestTraceCaptureScope capture(poll);
        captureRequestTrace(trace, false);
        expect(!poll.detail && poll.command == 3U, "steady poll did not suppress wrapper trace detail");
        captureRequestTrace(requestTrace("22222222-2222-4222-8222-222222222222", 34U));
        expect(poll.detail && poll.command == 34U, "later changed poll did not retain wrapper detail");
    }
}

void callsWithoutAServiceRequestStayQuietUnlessSlow()
{
    using namespace devour::diagnostics;
    using devour::app::detail::responsiveDetailWanted;
    const auto start = SpanClock::now();
    const RequestTrace cached{.started = start};
    expect(!responsiveDetailWanted(cached, start + std::chrono::milliseconds(2)),
        "a cached read still logs its timings every second");
    expect(responsiveDetailWanted(cached, start + std::chrono::milliseconds(250)),
        "a call that kept the window waiting left no trace");
    auto request = requestTrace("11111111-1111-4111-8111-111111111111", 3U, start);
    expect(responsiveDetailWanted(request, start), "a service request lost its timings");
    request.detail = false;
    expect(!responsiveDetailWanted(request, start + std::chrono::seconds(1)),
        "a steady poll regained its timings");
}

void coldTeardownDeadlineStaysOnItsOwnWorker()
{
    using namespace std::chrono_literals;
    using namespace devour::diagnostics;
    BlockingMultiAgent inner;
    devour::app::ResponsiveTunnelAgent agent(inner);
    const auto started = SpanClock::now();
    expect(agent.destroyForRecovery(42U) && inner.destroyed == std::vector<TunnelHandle>{42U},
        "responsive teardown lost the all-role recovery result");
    expect(inner.recoveryPurpose == RecoveryRequestPurpose &&
            inner.recoveryDeadline >= started && inner.recoveryDeadline <= SpanClock::now() + 5s,
        "the Windows cleanup budget did not reach the worker before native teardown");
    expect(currentRequestDeadline == (SpanClock::time_point::max)() && currentRequestPurpose == 0U,
        "recovery scope escaped onto the GUI thread");
}

void responsiveWorkersPersistAndKeepStopIndependent()
{
    const auto first = devour::app::runAgentCall([] { return std::this_thread::get_id(); });
    const auto second = devour::app::runAgentCall([] { return std::this_thread::get_id(); });
    const auto stop = devour::app::runAgentCancellation([] { return std::this_thread::get_id(); });
    const auto nextStop = devour::app::runAgentCancellation([] { return std::this_thread::get_id(); });
    expect(first == second && stop == nextStop && first != stop,
        "ordinary/Stop workers were restarted or shared their execution lane");
    std::promise<void> observationEntered, releaseObservation, admissionEntered;
    auto entered = observationEntered.get_future();
    auto release = releaseObservation.get_future().share();
    auto admissionStarted = admissionEntered.get_future();
    std::packaged_task<void()> observation([&] {
        observationEntered.set_value();
        release.wait();
    });
    auto finished = observation.get_future();
    devour::app::detail::responsiveWorkers().observation.enqueue(std::move(observation));
    entered.wait();
    std::packaged_task<void()> admission([&] {
        admissionEntered.set_value();
        release.wait();
    });
    auto admissionFinished = admission.get_future();
    devour::app::detail::responsiveWorkers().admission.enqueue(std::move(admission));
    admissionStarted.wait();
    // Neither call depends on the observer completing, and no observer event
    // loop can trap either continuation. Release before assertions on failure.
    const auto ordinaryResult = devour::app::runAgentCall([] { return 41; });
    const auto stopResult = devour::app::runAgentCancellation([] { return 43; });
    const bool observerStillHeld = finished.wait_for(std::chrono::milliseconds(0)) == std::future_status::timeout;
    releaseObservation.set_value(); finished.get(); admissionFinished.get();
    expect(ordinaryResult == 41 && stopResult == 43 && observerStillHeld,
        "a held owner observer delayed ordinary continuation or independent Stop");
}

void localActivationBypassesQueuedWorkerWithoutSkippingHealth()
{
    BlockingMultiAgent inner;
    inner.localActivation = true;
    devour::app::ResponsiveTunnelAgent agent(inner);
    std::promise<void> entered, release;
    auto waiting = entered.get_future();
    auto released = release.get_future().share();
    std::packaged_task<void()> held([&] { entered.set_value(); released.wait(); });
    auto finished = held.get_future();
    devour::app::detail::responsiveWorkers().ordinary.enqueue(std::move(held));
    waiting.wait();
    // The old worker round trip enters a nested loop and runs this timer.
    // The local path returns before processing an unrelated queued callback.
    bool timerReleasedWorker = false;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, [&] {
        timerReleasedWorker = true;
        release.set_value();
    });
    timer.start(0);
    const bool activated = agent.activate(7U);
    timer.stop();
    if (!timerReleasedWorker) release.set_value();
    finished.get();
    expect(activated && !timerReleasedWorker && inner.localActivationAttempts == 1U &&
        inner.activationThread == std::this_thread::get_id() && inner.healthHandles.empty(),
        "purely local activation waited for the ordinary worker or manufactured health proof");
    const auto proof = agent.health(7U);
    expect(proof.nativeAuthenticated && inner.healthHandles == std::vector<TunnelHandle>{7U} &&
        inner.healthThread != std::this_thread::get_id(),
        "local activation skipped authenticated health or moved its IPC onto the GUI thread");
}

void localActivationPreservesGenericAndInflightSerialization()
{
    BlockingMultiAgent inner;
    devour::app::ResponsiveTunnelAgent agent(inner);
    expect(agent.activate(7U) && inner.activationThread != std::this_thread::get_id(),
        "backend without local opt-in activated on the GUI thread");
    inner.localActivation = true;
    const auto attempts = inner.localActivationAttempts;
    devour::app::detail::agentCallsInFlight.fetch_add(1);
    const bool activated = agent.activate(7U);
    devour::app::detail::agentCallsInFlight.fetch_sub(1);
    expect(activated && inner.localActivationAttempts == attempts &&
        inner.activationThread != std::this_thread::get_id(),
        "local activation bypassed an in-flight agent operation");
    std::promise<void> held, release;
    auto entered = held.get_future();
    auto released = release.get_future().share();
    std::thread owner([&] {
        const std::lock_guard lock(devour::app::detail::agentCallMutex);
        held.set_value(); released.wait();
    });
    entered.wait();
    bool timerReleasedLock = false;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, [&] { timerReleasedLock = true; release.set_value(); });
    timer.start(0);
    const bool serialized = agent.activate(7U);
    timer.stop();
    if (!timerReleasedLock) release.set_value();
    owner.join();
    expect(serialized && inner.localActivationAttempts == attempts &&
        inner.activationThread != std::this_thread::get_id(),
        "local activation bypassed the ordinary mutation mutex");
}

void ownerReleaseWaitCannotPinNestedEventLoop()
{
    using namespace std::chrono_literals;
    const auto completion = std::make_shared<std::promise<void>>();
    auto finished = completion->get_future();
    const auto start = std::chrono::steady_clock::now();
    const bool result = devour::app::runAgentCancellationUntil<bool>([completion] {
        std::this_thread::sleep_for(600ms);
        completion->set_value();
        return true;
    }, start + 60ms);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    const bool nestedWaitReleased = elapsed < 500ms && finished.wait_for(0ms) == std::future_status::timeout;
    finished.wait();
    expect(!result && nestedWaitReleased, "a stalled Stop worker kept its nested Qt loop alive");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<std::string, void (*)()>> tests{
        {"cached status during blocked prepare", cachedStatusReadsDuringBlockedPrepare},
        {"native multi forwarding", forwardsNativeMultiTunnelOperations},
        {"legacy single fallback", legacyAgentUsesSingleTunnelFallback},
        {"nested responsive calls stay serialized", nestedResponsiveCallsRemainSerialized},
        {"worker exception joins before propagation", workerExceptionPropagatesAfterJoin},
        {"callback exception joins before propagation", callbackExceptionJoinsWorkerBeforePropagation},
        {"completed continuation precedes queued optional callbacks", completedContinuationPrecedesQueuedOptionalCallbacks},
        {"worker trace purpose and capture remain scoped on exceptions", workerTracePurposeAndCaptureStayScopedAcrossExceptions},
        {"calls without a service request stay quiet unless slow", callsWithoutAServiceRequestStayQuietUnlessSlow},
        {"cold teardown deadline stays on its own worker", coldTeardownDeadlineStaysOnItsOwnWorker},
        {"persistent workers keep Stop and observer independent", responsiveWorkersPersistAndKeepStopIndependent},
        {"owner release deadline bounds a stalled worker in the nested loop", ownerReleaseWaitCannotPinNestedEventLoop},
        {"local activation bypasses queued worker without skipping health", localActivationBypassesQueuedWorkerWithoutSkippingHealth},
        {"local activation retains generic and in-flight serialization", localActivationPreservesGenericAndInflightSerialization},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
