#pragma once

#ifdef _WIN32

#include "agent/ConnectionDiagnosticService.h"
#include "agent/windows/WindowsConnectionDiagnosticSession.h"

#include <functional>
#include <memory>
#include <vector>

namespace devour::agent {

// An admitted work item owns its captured state until run returns. A concrete
// process-owned threadpool executor never waits for a blocked native callback
// in its service destructor, and never creates a detached thread per probe.
class IWindowsConnectionDiagnosticExecutor {
public:
    [[nodiscard]] virtual bool submit(std::function<void()> work,
        std::function<void()> observeDeadline) noexcept = 0;
    virtual ~IWindowsConnectionDiagnosticExecutor() = default;
};

[[nodiscard]] std::shared_ptr<IWindowsConnectionDiagnosticExecutor>
makeWindowsConnectionDiagnosticProcessExecutor();

struct WindowsConnectionDiagnosticServiceConfiguration {
    std::vector<WindowsDiagnosticApprovedEndpoint> endpoints; // 1..2 own trusted endpoints
    bool endpointPolicyApproved{false}; // root provenance, not GUI capability
    // Offline tests inject deterministic local UUIDs; production uses CNG.
    std::function<std::optional<OpaqueJobId>()> jobIdGenerator;
};

class WindowsConnectionDiagnosticService final : public IConnectionDiagnosticService {
public:
    WindowsConnectionDiagnosticService(
        WindowsConnectionDiagnosticServiceConfiguration,
        std::shared_ptr<IWindowsConnectionDiagnosticSessionSource>,
        std::shared_ptr<IWindowsConnectionDiagnosticNativeApi>,
        std::shared_ptr<IWindowsDiagnosticSteadyClock>,
        std::shared_ptr<IWindowsConnectionDiagnosticExecutor>);
    ~WindowsConnectionDiagnosticService() override;
    [[nodiscard]] ConnectionDiagnosticCapabilities capabilities() const noexcept override;
    [[nodiscard]] DiagnosticStartResult start(const AuthenticatedDiagnosticActor&, OpaqueOperationId) noexcept override;
    [[nodiscard]] DiagnosticPollResult poll(const AuthenticatedDiagnosticActor&, OpaqueJobId) noexcept override;
    [[nodiscard]] DiagnosticCancelResult cancel(const AuthenticatedDiagnosticActor&, OpaqueJobId) noexcept override;
    [[nodiscard]] LocalAgentTunnelRouteResult diagnosticTunnelRoute(const AuthenticatedDiagnosticActor&) noexcept override;
    void requestShutdown() noexcept override;
private:
    struct State;
    std::shared_ptr<State> state_;
};

} // namespace devour::agent

#endif
