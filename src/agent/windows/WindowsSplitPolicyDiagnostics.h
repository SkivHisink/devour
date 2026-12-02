#pragma once

#include "agent/LocalAgentWire.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

namespace devour::agent {

// Stable, numeric-only split admission diagnostics. Operation 760 identifies
// this reason namespace; native_substep is the leaf, command is 13/3/11.
// 100-199 pipe, 200-299 coordinator, 300-399 durable service, 400-499 WFP.
inline void recordWindowsSplitPolicyResult(const LocalAgentCommand command,
    const unsigned reason, const LocalAgentError error = LocalAgentError::Rejected) noexcept
{
    if (command != LocalAgentCommand::SetSplitTunnelPolicy &&
        command != LocalAgentCommand::ConnectSession && command != LocalAgentCommand::PrepareStandby) return;
    diagnostics::record(diagnostics::Event::AgentCommandResult, {
        {diagnostics::Field::Operation, 760U},
        {diagnostics::Field::Command, static_cast<std::uint64_t>(command)},
        {diagnostics::Field::NativeSubstep, reason},
        {diagnostics::Field::Error, static_cast<std::uint64_t>(error)},
        {diagnostics::Field::AgentError, static_cast<std::uint64_t>(error)},
        {diagnostics::Field::Success, error == LocalAgentError::None},
    });
}

enum class WindowsRoutingRulesStep : unsigned {
    RoleAdmission = 500U, Compile, ProjectDnsAnswers, RouteStaging,
    WfpReplacement, RouteRetirement, AdapterDns, NativeReadback,
    ResolverStart, ResolverStop, CommitAuthority, CaptureReplacement, Rollback, ActiveHealth,
};

inline LocalAgentError recordWindowsRoutingRulesFailure(const WindowsRoutingRulesStep step,
    const LocalAgentError error = LocalAgentError::RoutingRulesApplyFailed) noexcept
{
    diagnostics::record(diagnostics::Event::AgentCommandResult, {
        {diagnostics::Field::Operation, 760U},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        {diagnostics::Field::NativeSubstep, static_cast<unsigned>(step)},
        {diagnostics::Field::AgentError, static_cast<unsigned>(error)},
        {diagnostics::Field::Success, 0U},
    });
    return error;
}

} // namespace devour::agent
