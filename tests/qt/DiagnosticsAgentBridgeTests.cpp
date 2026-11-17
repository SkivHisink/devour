#include "app/DiagnosticsAgentBridge.h"
#include <QCoreApplication>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {
using namespace devour;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
constexpr std::int64_t Epoch = 10000000000LL;
void expect(bool value, const char* text) { if (!value) throw std::runtime_error(text); }
agent::ConnectionDiagnosticJobStatus finished()
{
    agent::ConnectionDiagnosticJobStatus result{
        .job = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", .revision = 2U,
        .state = agent::DiagnosticJobState::Completed, .protocol = agent::DiagnosticProtocol::WireGuard,
        .elapsedMilliseconds = 4U,
    };
    result.timingProvenance = agent::ConnectionDiagnosticTimingProvenance::WindowsQpcSteadyNanoseconds;
    result.startedSteadyNanoseconds = Epoch; result.completedSteadyNanoseconds = Epoch + 4000000LL;
    for (std::size_t i = 0; i < result.stages.size(); ++i) {
        auto& row = result.stages[i]; row.outcome = agent::ConnectionDiagnosticOutcome::Passed;
        row.durationMilliseconds = 1U;
        row.startedSteadyNanoseconds = Epoch + static_cast<std::int64_t>(i) * 1000000LL;
        row.completedSteadyNanoseconds = *row.startedSteadyNanoseconds + 1000000LL;
    }
    expect(agent::isValidConnectionDiagnosticJobStatus(result), "invalid native fixture");
    return result;
}
class Agent final : public agent::ILocalAgentClient {
public:
    agent::LocalAgentCapabilities capabilities() override { ++legacy; return {}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override { ++legacy; return {}; }
    agent::LocalAgentHealthResult sessionHealth() override { ++legacy; return {}; }
    agent::LocalAgentTunnelRouteResult tunnelRoute() override { ++legacy; return {}; }
    agent::LocalAgentSessionResult sessionStatus() override { ++legacy; return {}; }
    agent::ConnectionDiagnosticCapabilities diagnosticCapabilities() override {
        return {.available = true, .supportedStageMask = agent::ConnectionDiagnosticAllStagesMask,
            .supportedProtocolMask = agent::ConnectionDiagnosticWireGuardMask, .cancellable = true};
    }
    agent::DiagnosticStartResult startConnectionDiagnostic(agent::OpaqueOperationId operation) override {
        ++starts; expect(agent::isCanonicalDiagnosticId(operation), "operation ID invalid");
        auto running = status; running.revision = 1U; running.state = agent::DiagnosticJobState::Running;
        running.completedSteadyNanoseconds.reset(); running.elapsedMilliseconds = 0U;
        for (auto& row : running.stages) {
            row.outcome = agent::ConnectionDiagnosticOutcome::Pending; row.reason = agent::ConnectionDiagnosticReason::None;
            row.startedSteadyNanoseconds.reset(); row.completedSteadyNanoseconds.reset(); row.durationMilliseconds = 0U;
        }
        return {.error = agent::ConnectionDiagnosticError::None, .status = running};
    }
    agent::DiagnosticPollResult pollConnectionDiagnostic(agent::OpaqueJobId) override {
        ++polls; return {.error = agent::ConnectionDiagnosticError::None, .status = status};
    }
    agent::DiagnosticCancelResult cancelConnectionDiagnostic(agent::OpaqueJobId) override { ++cancels; return {}; }
    agent::ConnectionDiagnosticJobStatus status = finished();
    int legacy{0}, starts{0}, polls{0}, cancels{0};
};
void run()
{
#ifdef _WIN32
    const diagnostics::DiagnosticGeneration generation{1U, 2U, 3U};
    auto now = Clock::time_point{std::chrono::duration_cast<Clock::duration>(10s)};
    const auto deadline = now + 15s;
    Agent agent; app::DiagnosticsAgentBridge bridge(agent, [&] { return now; });
    expect(bridge.checkAvailable(), "capability absent");
    auto first = bridge.start(generation, deadline, {});
    expect(first.available && !first.complete && first.observations.empty(), "start fabricated evidence");
    now += 10ms;
    auto result = bridge.poll(generation, deadline, {});
    expect(result.available && result.complete && result.observations.size() == 4U, "completed stages lost");
    for (std::size_t i = 0; i < 4U; ++i) {
        const auto& row = result.observations[i];
        expect(row.generation == generation && row.result == client::DiagnosticResult::Ok && row.actuallyStarted,
            "positive result lacks native evidence");
        expect(std::chrono::duration_cast<std::chrono::nanoseconds>(row.startedAt.time_since_epoch()).count() ==
            Epoch + static_cast<std::int64_t>(i) * 1000000LL, "poll reanchored native timestamp");
    }
    expect(agent.legacy == 0 && agent.starts == 1 && agent.polls == 1, "legacy or duplicate start called");
    expect(!bridge.poll(generation, deadline, {}).available, "terminal poll restarted job");

    now -= 10ms;
    (void)bridge.start(generation, deadline, {});
    now += 10ms;
    auto wrong = generation; ++wrong.account;
    const auto count = agent.polls;
    expect(!bridge.poll(wrong, deadline, {}).available && agent.polls == count, "stale scope reached IPC");
    expect(!bridge.poll(generation, deadline + 1s, {}).available && agent.polls == count, "deadline was extended");
    agent.status.job = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    expect(!bridge.poll(generation, deadline, {}).available, "foreign job accepted");
    agent.status = finished();
    bridge.cancel(generation, {});
    expect(agent.cancels == 1 && agent.legacy == 0, "cancel changed primary session");

    std::stop_source stop; stop.request_stop();
    const auto starts = agent.starts;
    expect(!bridge.start(generation, deadline, {.stopToken = stop.get_token()}).available && agent.starts == starts,
        "pre-cancelled request reached agent");
    expect(!bridge.start(generation, now, {}).available && agent.starts == starts, "spent budget admitted job");

    now -= 10ms;
    (void)bridge.start(generation, deadline, {});
    now = deadline;
    expect(!bridge.poll(generation, deadline, {}).available && agent.cancels == 2, "expired job was not cancelled");
#endif
}
}
int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    try { run(); std::cout << "[PASS] native bridge binding, provenance, cancellation and read-only isolation\n"; }
    catch (const std::exception& error) { std::cerr << "[FAIL] " << error.what() << '\n'; return 1; }
}
