#pragma once

#include "agent/LocalAgentContract.h"
#include "app/DiagnosticsSubmissionRuntime.h"

#include <functional>

namespace devour::app {

// Serial-worker adapter. No legacy health/route calls or VPN mutations.
class DiagnosticsAgentBridge final {
public:
    using Clock = std::chrono::steady_clock;
    DiagnosticsAgentBridge(agent::ILocalAgentClient&,
        std::function<Clock::time_point()> now = {});
    [[nodiscard]] bool checkAvailable();
    [[nodiscard]] DiagnosticsNativeUpdate start(diagnostics::DiagnosticGeneration,
        Clock::time_point deadline, const client::ClientApiRequestControl&);
    [[nodiscard]] DiagnosticsNativeUpdate poll(diagnostics::DiagnosticGeneration,
        Clock::time_point deadline, const client::ClientApiRequestControl&);
    void cancel(diagnostics::DiagnosticGeneration, const client::ClientApiRequestControl&);
private:
    [[nodiscard]] bool allowed(Clock::time_point, const client::ClientApiRequestControl&) const;
    [[nodiscard]] DiagnosticsNativeUpdate accept(const agent::ConnectionDiagnosticJobResult&,
        diagnostics::DiagnosticGeneration);
    agent::ILocalAgentClient& agent_;
    std::function<Clock::time_point()> now_;
    std::optional<agent::OpaqueJobId> job_;
    diagnostics::DiagnosticGeneration generation_;
    Clock::time_point deadline_{};
    Clock::time_point admittedAt_{};
    std::optional<Clock::time_point> previousCompletion_;
    std::uint32_t revision_{0U};
    std::size_t completedStages_{0U};
};

} // namespace devour::app
