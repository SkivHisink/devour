#pragma once

#ifdef _WIN32

#include "agent/ProtocolDescriptor.h"
#include "diagnostics/DiagnosticLog.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <optional>

namespace devour::agent::detail {

[[nodiscard]] constexpr std::uint64_t windowsUserspaceDiagnosticProtocol(
    const ProtocolEngineKind engine) noexcept
{
    // Match WindowsWireGuardSession and the other agent RuntimeFailure events.
    return static_cast<std::uint64_t>(engine) + 1U;
}

// An exact held child handle, never PID rediscovery. The diagnostic API accepts
// numeric fields only, so stderr/configuration cannot accidentally cross it.
[[nodiscard]] inline std::optional<std::uint32_t> unexpectedWindowsUserspaceEngineExit(
    void* process, const ProtocolEngineKind engine, bool& reported,
    const std::uint64_t operation) noexcept
{
    DWORD code = STILL_ACTIVE;
    if (!process || !GetExitCodeProcess(process, &code) || code == STILL_ACTIVE) return std::nullopt;
    if (!reported) {
        reported = true;
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Protocol, windowsUserspaceDiagnosticProtocol(engine)},
            {diagnostics::Field::Operation, operation},
            {diagnostics::Field::SystemError, code},
        });
    }
    return static_cast<std::uint32_t>(code);
}

} // namespace devour::agent::detail

#endif
