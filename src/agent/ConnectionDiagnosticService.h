#pragma once

#include "agent/ConnectionDiagnosticContract.h"
#include "agent/DiagnosticActor.h"
#include "agent/LocalAgentContract.h"

namespace devour::agent {

class IConnectionDiagnosticService {
public:
    virtual ~IConnectionDiagnosticService() = default;
    [[nodiscard]] virtual ConnectionDiagnosticCapabilities capabilities() const noexcept = 0;
    [[nodiscard]] virtual DiagnosticStartResult start(const AuthenticatedDiagnosticActor&, OpaqueOperationId) noexcept = 0;
    [[nodiscard]] virtual DiagnosticPollResult poll(const AuthenticatedDiagnosticActor&, OpaqueJobId) noexcept = 0;
    [[nodiscard]] virtual DiagnosticCancelResult cancel(const AuthenticatedDiagnosticActor&, OpaqueJobId) noexcept = 0;
    // Runtime/API-only existing typed route, never the public job DTO/QML or
    // upload. Implementations capture and fence a read-only native source;
    // default unavailable never calls legacy health/continuation/tunnelRoute.
    [[nodiscard]] virtual LocalAgentTunnelRouteResult diagnosticTunnelRoute(const AuthenticatedDiagnosticActor&) noexcept
    { return {.error = LocalAgentError::CapabilityUnavailable}; }
    virtual void requestShutdown() noexcept = 0;
};

struct LocalAgentWireRequest;
struct LocalAgentWireResponse;
// Pure authenticated dispatch seam shared by pipe handler and offline tests.
// Only commands19..23 are admitted; no fallback or legacy VPN mutation.
[[nodiscard]] LocalAgentWireResponse dispatchConnectionDiagnosticRequest(
    const LocalAgentWireRequest&, const AuthenticatedDiagnosticActor&, IConnectionDiagnosticService*) noexcept;

} // namespace devour::agent
