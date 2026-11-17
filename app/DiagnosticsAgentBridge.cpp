#include "app/DiagnosticsAgentBridge.h"

#include <QUuid>
#include <limits>
#include <ratio>

namespace devour::app {
namespace {
using Reason = diagnostics::LocalDiagnosticReason;
Reason reason(agent::ConnectionDiagnosticReason value)
{
    using R = agent::ConnectionDiagnosticReason;
    switch (value) {
    case R::None: return Reason::None;
    case R::NoActiveSession: return Reason::NoActiveSession;
    case R::SessionChanged: case R::OwnerMismatch: return Reason::RouteChanged;
    case R::UserCancelled: case R::AgentStopping: return Reason::Cancelled;
    case R::Deadline: return Reason::BudgetExhausted;
    case R::BindingUnproven: case R::BindingEscaped: return Reason::UnprovenBinding;
    case R::LocalProxy: return Reason::InconclusiveProxy;
    case R::HandshakeStale: case R::EngineNotReady: case R::PeerReceiveUnobserved: return Reason::StaleObservation;
    default: return Reason::AgentCapabilityUnavailable;
    }
}
std::optional<std::chrono::steady_clock::time_point> nativeTime(std::int64_t value)
{
#ifdef _WIN32
    static_assert(std::ratio_equal_v<std::chrono::steady_clock::period, std::nano>);
    return std::chrono::steady_clock::time_point{std::chrono::steady_clock::duration{value}};
#else
    (void)value; return std::nullopt;
#endif
}
}
DiagnosticsAgentBridge::DiagnosticsAgentBridge(agent::ILocalAgentClient& agent,
    std::function<Clock::time_point()> now) : agent_(agent), now_(std::move(now))
{ if (!now_) now_ = [] { return Clock::now(); }; }
bool DiagnosticsAgentBridge::allowed(Clock::time_point deadline, const client::ClientApiRequestControl& control) const
{ const auto now = now_(); return !control.stopToken.stop_requested() && now < deadline && (!control.deadline || now < *control.deadline); }
bool DiagnosticsAgentBridge::checkAvailable()
{ const auto caps = agent_.diagnosticCapabilities(); return agent::isValidConnectionDiagnosticCapabilities(caps) && caps.available; }
DiagnosticsNativeUpdate DiagnosticsAgentBridge::start(diagnostics::DiagnosticGeneration generation,
    Clock::time_point deadline, const client::ClientApiRequestControl& control)
{
    if (!allowed(deadline, control)) return {.error = DiagnosticUiError::Cancelled};
    const auto admittedAt = now_();
    const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
    const auto result = agent_.startConnectionDiagnostic(id);
    if (!allowed(deadline, control)) {
        if (result.succeeded()) (void)agent_.cancelConnectionDiagnostic(result.status->job);
        return {.error = DiagnosticUiError::Cancelled};
    }
    if (!result.succeeded()) return {.error = result.error == agent::ConnectionDiagnosticError::Busy
        ? DiagnosticUiError::RequestInProgress : DiagnosticUiError::CapabilityUnavailable};
    job_ = result.status->job; generation_ = generation; deadline_ = deadline; admittedAt_ = admittedAt;
    revision_ = 0U; completedStages_ = 0U; previousCompletion_.reset();
    return accept(result, generation);
}
DiagnosticsNativeUpdate DiagnosticsAgentBridge::poll(diagnostics::DiagnosticGeneration generation,
    Clock::time_point deadline, const client::ClientApiRequestControl& control)
{
    if (!job_ || generation != generation_ || deadline != deadline_) return {.error = DiagnosticUiError::SessionChanged};
    if (!allowed(deadline_, control)) { cancel(generation, control); return {.error = DiagnosticUiError::Cancelled}; }
    const auto result = agent_.pollConnectionDiagnostic(*job_);
    if (!allowed(deadline_, control)) { cancel(generation, control); return {.error = DiagnosticUiError::Cancelled}; }
    return accept(result, generation);
}
void DiagnosticsAgentBridge::cancel(diagnostics::DiagnosticGeneration generation, const client::ClientApiRequestControl&)
{
    if (job_ && generation == generation_) {
        (void)agent_.cancelConnectionDiagnostic(*job_);
        job_.reset();
    }
}
DiagnosticsNativeUpdate DiagnosticsAgentBridge::accept(const agent::ConnectionDiagnosticJobResult& result,
    diagnostics::DiagnosticGeneration generation)
{
    using Outcome = agent::ConnectionDiagnosticOutcome;
    using Result = client::DiagnosticResult;
    using Error = client::DiagnosticError;
    using Evidence = diagnostics::DiagnosticEvidence;
    if (!result.succeeded() || !agent::isValidConnectionDiagnosticJobResult(result) || !job_ ||
        result.status->job != *job_ || generation != generation_ || result.status->revision < revision_ ||
        result.status->timingProvenance != agent::ConnectionDiagnosticTimingProvenance::WindowsQpcSteadyNanoseconds ||
        !result.status->startedSteadyNanoseconds) return {.error = DiagnosticUiError::InvalidResponse};
    const auto& status = *result.status;
    const auto jobStart = nativeTime(*status.startedSteadyNanoseconds);
    if (!jobStart || *jobStart < admittedAt_ || *jobStart >= deadline_) return {.error = DiagnosticUiError::InvalidResponse};
    DiagnosticsNativeUpdate update{.available = true, .complete = status.state != agent::DiagnosticJobState::Running};
    auto previousCompletion = previousCompletion_;
    auto completedStages = completedStages_;
    for (std::size_t index = completedStages_; index < status.stages.size(); ++index) {
        const auto& stage = status.stages[index];
        if (stage.outcome == Outcome::Pending || stage.outcome == Outcome::Running) break;
        diagnostics::DiagnosticProbeObservation observation{.generation = generation,
            .stage = static_cast<client::DiagnosticStage>(index), .reason = reason(stage.reason)};
        if (stage.startedSteadyNanoseconds && stage.completedSteadyNanoseconds) {
            const auto start = nativeTime(*stage.startedSteadyNanoseconds);
            const auto end = nativeTime(*stage.completedSteadyNanoseconds);
            if (!start || !end || *start < *jobStart || *end < *start || *end > now_() || *end > deadline_ ||
                (previousCompletion && *start < *previousCompletion)) return {.error = DiagnosticUiError::InvalidResponse};
            observation.startedAt = *start; observation.completedAt = *end; observation.actuallyStarted = true;
        } else {
            if (stage.outcome != Outcome::Skipped && stage.outcome != Outcome::Cancelled) return {.error = DiagnosticUiError::InvalidResponse};
            observation.startedAt = observation.completedAt = previousCompletion.value_or(*jobStart);
        }
        observation.result = Result::Skipped; observation.error = Error::None;
        if (stage.outcome == Outcome::Passed) {
            if (!observation.actuallyStarted || stage.reason != agent::ConnectionDiagnosticReason::None)
                return {.error = DiagnosticUiError::InvalidResponse};
            observation.result = Result::Ok;
            constexpr Evidence evidence[]{Evidence::BoundDns, Evidence::AuthenticatedEngineHandshakePeerRx, Evidence::BoundEgress, Evidence::BoundHttps204};
            observation.evidence = evidence[index];
        } else if (stage.outcome == Outcome::Failed) {
            observation.result = Result::Failed;
            constexpr Error error[]{Error::DnsFailed, Error::EntryUnreachable, Error::ExitUnreachable, Error::ProtocolError};
            observation.error = error[index];
        } else if (stage.outcome == Outcome::TimedOut) { observation.result = Result::Timeout; observation.error = Error::Timeout; }
        previousCompletion = observation.completedAt;
        update.observations.push_back(observation);
        ++completedStages;
    }
    previousCompletion_ = previousCompletion;
    completedStages_ = completedStages;
    revision_ = status.revision;
    if (update.complete) job_.reset();
    return update;
}
} // namespace devour::app
