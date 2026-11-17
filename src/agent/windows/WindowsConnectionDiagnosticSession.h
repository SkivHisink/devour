#pragma once

#ifdef _WIN32

#include "agent/DiagnosticActor.h"
#include "agent/ConnectionDiagnosticContract.h"
#include "agent/LocalAgentContract.h"
#include "agent/VpnAdapter.h"
#include "agent/windows/WindowsConnectionDiagnosticNativeApi.h"

#include <functional>
#include <memory>
#include <optional>

namespace devour::agent {

class WindowsWireGuardSession;

struct WindowsDiagnosticOwnerObservation {
    VpnAdapterHealth health;
    WindowsDiagnosticSteadyTime observedAt{};
    VpnInstanceHandle instanceHandle{InvalidVpnInstanceHandle};
    std::uint64_t activeGeneration{0};
    std::uint64_t watchdogGeneration{0};
};

struct WindowsConnectionDiagnosticBinding {
    AuthenticatedDiagnosticActor::OwnerKey actorOwner{};
    std::uint64_t authorizationEpoch{0};
    std::uint64_t sessionEpoch{0};
    LocalAgentSessionSelection selection;
    VpnInstanceHandle instanceHandle{InvalidVpnInstanceHandle};
    std::uint64_t interfaceLuid{0};
    std::uint64_t activeGeneration{0};
    std::uint64_t watchdogGeneration{0};
    WindowsDiagnosticOwnerObservation ownerObservation;
    DiagnosticProtocol protocol{DiagnosticProtocol::Unsupported};
};

enum class WindowsDiagnosticSessionCaptureError : std::uint8_t {
    None, Unavailable, Busy, OwnerMismatch, SessionChanged,
};

struct WindowsDiagnosticSessionCaptureResult {
    WindowsDiagnosticSessionCaptureError error{WindowsDiagnosticSessionCaptureError::Unavailable};
    std::optional<WindowsConnectionDiagnosticBinding> binding;
};

struct WindowsDiagnosticSessionRouteResult {
    WindowsDiagnosticSessionCaptureError error{WindowsDiagnosticSessionCaptureError::Unavailable};
    std::optional<LocalAgentTunnelRoute> route;
    std::optional<WindowsDiagnosticBoundNetwork> network;
};

class IWindowsConnectionDiagnosticSessionSource {
public:
    [[nodiscard]] virtual WindowsDiagnosticSessionCaptureResult capture(
        const AuthenticatedDiagnosticActor&) noexcept = 0;
    [[nodiscard]] virtual WindowsDiagnosticSessionCaptureError checkCurrent(
        const AuthenticatedDiagnosticActor&, const WindowsConnectionDiagnosticBinding&) noexcept = 0;
    // All OS readback occurs outside lifecycle/state locks; before/after fences
    // cannot repair, checkpoint, continue or clean up the primary session.
    [[nodiscard]] virtual WindowsDiagnosticSessionRouteResult readRoute(
        const AuthenticatedDiagnosticActor&, const WindowsConnectionDiagnosticBinding&) noexcept = 0;
    virtual ~IWindowsConnectionDiagnosticSessionSource() = default;
};

// Admission is root-owned and trusted, never GUI state. Today it is the held
// kernel-authorized single SID; C6/C11 may inject current owner lease admission.
using WindowsDiagnosticOwnerAdmission =
    std::function<bool(const AuthenticatedDiagnosticActor&)>;

class WindowsConnectionDiagnosticSession final
    : public IWindowsConnectionDiagnosticSessionSource {
public:
    WindowsConnectionDiagnosticSession(
        std::shared_ptr<WindowsWireGuardSession>, WindowsDiagnosticOwnerAdmission admission);
    [[nodiscard]] WindowsDiagnosticSessionCaptureResult capture(
        const AuthenticatedDiagnosticActor&) noexcept override;
    [[nodiscard]] WindowsDiagnosticSessionCaptureError checkCurrent(
        const AuthenticatedDiagnosticActor&, const WindowsConnectionDiagnosticBinding&) noexcept override;
    [[nodiscard]] WindowsDiagnosticSessionRouteResult readRoute(
        const AuthenticatedDiagnosticActor&, const WindowsConnectionDiagnosticBinding&) noexcept override;
private:
    [[nodiscard]] bool admitted(const AuthenticatedDiagnosticActor&) const noexcept;
    std::shared_ptr<WindowsWireGuardSession> session_;
    WindowsDiagnosticOwnerAdmission admission_;
};

} // namespace devour::agent

#endif
