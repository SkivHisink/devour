#include "agent/windows/WindowsConnectionDiagnosticNativeApi.h"

#ifdef _WIN32

#include "agent/windows/WindowsDiagnosticNativeOperations.h"

#include <utility>

namespace devour::agent {

std::int64_t windowsDiagnosticSteadyNanoseconds(const WindowsDiagnosticSteadyTime value) noexcept
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(value.time_since_epoch()).count();
}

WindowsDiagnosticSteadyTime WindowsDiagnosticSystemSteadyClock::now() const noexcept
{
    return std::chrono::steady_clock::now();
}

WindowsConnectionDiagnosticNativeApi::WindowsConnectionDiagnosticNativeApi(
    std::shared_ptr<IWindowsDiagnosticNativeOperations> operations)
    : operations_(std::move(operations)) { }

WindowsDiagnosticNativeCapabilities WindowsConnectionDiagnosticNativeApi::capabilities() const noexcept
{
    return operations_ ? operations_->capabilities() : WindowsDiagnosticNativeCapabilities{};
}

WindowsDiagnosticResolvedAddresses WindowsConnectionDiagnosticNativeApi::resolve(
    const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint,
    const WindowsDiagnosticBudget& budget) noexcept
{
    return operations_ ? operations_->resolve(network, endpoint, budget) : WindowsDiagnosticResolvedAddresses{};
}

WindowsDiagnosticNativeVerdict WindowsConnectionDiagnosticNativeApi::proveEgress(
    const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint,
    const WindowsDiagnosticBudget& budget) noexcept
{
    return operations_ ? operations_->proveUdpEgress(network, endpoint, budget) : WindowsDiagnosticNativeVerdict{};
}

WindowsDiagnosticNativeVerdict WindowsConnectionDiagnosticNativeApi::request204(
    const WindowsDiagnosticBoundNetwork& network, const WindowsDiagnosticApprovedEndpoint& endpoint,
    const WindowsDiagnosticResolvedAddresses& resolved, const WindowsDiagnosticBudget& budget) noexcept
{
    return operations_ ? operations_->requestHttps204(network, endpoint, resolved, budget) : WindowsDiagnosticNativeVerdict{};
}

void WindowsConnectionDiagnosticNativeApi::requestStop() noexcept
{
    if (operations_) operations_->requestStop();
}

WindowsDiagnosticNativeDrainState WindowsConnectionDiagnosticNativeApi::drainState() const noexcept
{
    return operations_ ? operations_->drainState() : WindowsDiagnosticNativeDrainState::Quiescent;
}

} // namespace devour::agent

#endif
