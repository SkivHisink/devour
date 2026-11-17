#include "agent/windows/WindowsConnectionDiagnosticNativeApi.h"
#include "agent/windows/WindowsDiagnosticNativeOperations.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace devour::agent;
void expect(const bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
class Operations final : public IWindowsDiagnosticNativeOperations {
public:
    unsigned dns{0}, exit{0}, http{0}, stop{0};
    WindowsDiagnosticBudget observedBudget;
    const WindowsDiagnosticBoundNetwork* observedNetwork{nullptr};
    const WindowsDiagnosticApprovedEndpoint* observedEndpoint{nullptr};
    const WindowsDiagnosticResolvedAddresses* observedResolved{nullptr};
    WindowsDiagnosticNativeCapabilities capabilities() const noexcept override { return {true, true, false}; }
    WindowsDiagnosticResolvedAddresses resolve(const WindowsDiagnosticBoundNetwork& network,
        const WindowsDiagnosticApprovedEndpoint& endpoint, const WindowsDiagnosticBudget& budget) noexcept override
    {
        ++dns; observedNetwork = &network; observedEndpoint = &endpoint; observedBudget = budget;
        return {.verdict = {.outcome = WindowsDiagnosticNativeOutcome::Passed,
            .reason = WindowsDiagnosticNativeReason::None, .evidence = WindowsDiagnosticNativeEvidence::BoundDns,
            .startedSteadyNanoseconds = 12, .completedSteadyNanoseconds = 16, .actuallyStarted = true},
            .addresses = {"203.0.113.7"}, .endpointEpoch = endpoint.policyEpoch, .bindingEpoch = network.bindingEpoch};
    }
    WindowsDiagnosticNativeVerdict proveUdpEgress(const WindowsDiagnosticBoundNetwork&,
        const WindowsDiagnosticApprovedEndpoint&, const WindowsDiagnosticBudget&) noexcept override
    { ++exit; return {.outcome = WindowsDiagnosticNativeOutcome::Passed, .reason = WindowsDiagnosticNativeReason::None,
        .evidence = WindowsDiagnosticNativeEvidence::BoundEgress}; }
    WindowsDiagnosticNativeVerdict requestHttps204(const WindowsDiagnosticBoundNetwork&,
        const WindowsDiagnosticApprovedEndpoint&, const WindowsDiagnosticResolvedAddresses& resolved,
        const WindowsDiagnosticBudget&) noexcept override
    { ++http; observedResolved = &resolved; return {.reason = WindowsDiagnosticNativeReason::TlsUnconfirmed}; }
    void requestStop() noexcept override { ++stop; }
    WindowsDiagnosticNativeDrainState drainState() const noexcept override { return WindowsDiagnosticNativeDrainState::Running; }
};
}
int main()
{
    try {
        WindowsConnectionDiagnosticNativeApi missing(nullptr);
        const WindowsDiagnosticBoundNetwork network{.interfaceLuid = 7, .interfaceIndex = 8,
            .preferredLocalAddresses = {"10.7.0.2"}, .approvedTunnelDns = {"9.9.9.9"}, .bindingEpoch = 3};
        const WindowsDiagnosticApprovedEndpoint endpoint{.asciiHost = "diagnostics.example.invalid",
            .originFormPath = "/204", .policyEpoch = 4};
        std::stop_source stop;
        const WindowsDiagnosticBudget budget{.jobDeadline = WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(100)),
            .stageDeadline = WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(80)), .stop = stop.get_token()};
        expect(!missing.capabilities().boundDns && missing.resolve(network, endpoint, budget).addresses.empty() &&
            missing.request204(network, endpoint, {}, budget).outcome == WindowsDiagnosticNativeOutcome::Skipped &&
            missing.drainState() == WindowsDiagnosticNativeDrainState::Quiescent, "missing backend fabricated evidence");
        auto operations = std::make_shared<Operations>(); WindowsConnectionDiagnosticNativeApi api(operations);
        const auto result = api.resolve(network, endpoint, budget);
        expect(operations->observedNetwork == &network && operations->observedEndpoint == &endpoint &&
            operations->observedBudget.jobDeadline == budget.jobDeadline &&
            operations->observedBudget.stageDeadline == budget.stageDeadline &&
            result.verdict.startedSteadyNanoseconds == 12 && result.verdict.completedSteadyNanoseconds == 16,
            "adapter replaced trusted binding/budget/producer stamps");
        expect(api.proveEgress(network, endpoint, budget).evidence == WindowsDiagnosticNativeEvidence::BoundEgress &&
            api.request204(network, endpoint, result, budget).reason == WindowsDiagnosticNativeReason::TlsUnconfirmed &&
            operations->observedResolved == &result && operations->exit == 1 && operations->http == 1,
            "adapter conflated exit and HTTP or lost dependency");
        stop.request_stop(); expect(operations->observedBudget.stop.stop_requested(), "stop token lost");
        api.requestStop(); expect(operations->stop == 1 && api.drainState() == WindowsDiagnosticNativeDrainState::Running &&
            api.capabilities().boundUdpEgress && !api.capabilities().boundHttps204, "native limitation hidden");
        expect(windowsDiagnosticSteadyNanoseconds(WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(123456789))) == 123456789,
            "exact QPC epoch conversion lost precision");
        std::cout << "[PASS] unavailable/forwarding/provenance/separate-egress/stop/drain\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << "[FAIL] " << error.what() << '\n'; return 1; }
}
