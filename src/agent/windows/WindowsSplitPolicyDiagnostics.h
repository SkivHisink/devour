#pragma once

#include "agent/LocalAgentWire.h"
#include "diagnostics/DiagnosticLog.h"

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

} // namespace devour::agent
