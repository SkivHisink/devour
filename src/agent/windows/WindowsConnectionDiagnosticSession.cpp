#include "agent/windows/WindowsConnectionDiagnosticSession.h"

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardSession.h"

#include <utility>

namespace devour::agent {

WindowsConnectionDiagnosticSession::WindowsConnectionDiagnosticSession(
    std::shared_ptr<WindowsWireGuardSession> session, WindowsDiagnosticOwnerAdmission admission)
    : session_(std::move(session)), admission_(std::move(admission)) { }

bool WindowsConnectionDiagnosticSession::admitted(const AuthenticatedDiagnosticActor& actor) const noexcept
{
    try { return session_ && admission_ && actor.alive() && admission_(actor); }
    catch (...) { return false; }
}

WindowsDiagnosticSessionCaptureResult WindowsConnectionDiagnosticSession::capture(
    const AuthenticatedDiagnosticActor& actor) noexcept
{
    if (!admitted(actor)) return {.error = WindowsDiagnosticSessionCaptureError::OwnerMismatch};
    auto result = session_->captureConnectionDiagnosticBinding(actor);
    if (!admitted(actor)) return {.error = WindowsDiagnosticSessionCaptureError::OwnerMismatch};
    return result;
}

WindowsDiagnosticSessionCaptureError WindowsConnectionDiagnosticSession::checkCurrent(
    const AuthenticatedDiagnosticActor& actor, const WindowsConnectionDiagnosticBinding& binding) noexcept
{
    return admitted(actor) ? session_->connectionDiagnosticBindingCurrent(actor, binding)
        : WindowsDiagnosticSessionCaptureError::OwnerMismatch;
}

WindowsDiagnosticSessionRouteResult WindowsConnectionDiagnosticSession::readRoute(
    const AuthenticatedDiagnosticActor& actor, const WindowsConnectionDiagnosticBinding& binding) noexcept
{
    if (!admitted(actor)) return {.error = WindowsDiagnosticSessionCaptureError::OwnerMismatch};
    auto result = session_->readConnectionDiagnosticRoute(actor, binding);
    if (!admitted(actor)) return {.error = WindowsDiagnosticSessionCaptureError::OwnerMismatch};
    return result;
}

} // namespace devour::agent

#endif
