#include "agent/ConnectionDiagnosticContract.h"
#include "agent/ConnectionDiagnosticService.h"
#include "agent/LocalAgentWire.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace devour::agent {

ConnectionDiagnosticIpcBudget::ConnectionDiagnosticIpcBudget(const Clock::time_point admittedAt,
    const std::chrono::milliseconds connectLimit, const std::chrono::milliseconds requestLimit) noexcept
    : deadline_(admittedAt)
{
    const auto limit = (std::min)({connectLimit, requestLimit,
        std::chrono::milliseconds{ConnectionDiagnosticIpcBudgetMilliseconds}});
    if (limit <= std::chrono::milliseconds::zero()) return;
    const auto duration = std::chrono::duration_cast<Clock::duration>(limit);
    deadline_ = admittedAt > Clock::time_point::max() - duration
        ? Clock::time_point::max() : admittedAt + duration;
}

std::chrono::milliseconds ConnectionDiagnosticIpcBudget::remaining(const Clock::time_point now) const noexcept
{
    if (now >= deadline_) return std::chrono::milliseconds::zero();
    const auto maximum = std::chrono::duration_cast<Clock::duration>(
        std::chrono::milliseconds{ConnectionDiagnosticIpcBudgetMilliseconds});
    // Bound before subtracting: two individually valid injected clock values
    // can otherwise overflow the signed duration representation.
    if (now <= Clock::time_point::max() - maximum && now + maximum <= deadline_)
        return std::chrono::milliseconds{ConnectionDiagnosticIpcBudgetMilliseconds};
    return (std::min)(std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - now),
        std::chrono::milliseconds{ConnectionDiagnosticIpcBudgetMilliseconds});
}
namespace {
constexpr std::uint64_t NanosecondsPerMillisecond = 1000000U;

bool validTimestamps(const std::optional<std::int64_t>& start, const std::optional<std::int64_t>& end,
    const std::uint32_t duration, const std::uint32_t budget) noexcept
{
    if (start && *start < 0) return false;
    if (end && (!start || *end < *start)) return false;
    if (!end) return duration == 0U;
    const auto elapsed = static_cast<std::uint64_t>(*end) - static_cast<std::uint64_t>(*start);
    return elapsed <= static_cast<std::uint64_t>(budget) * NanosecondsPerMillisecond &&
        elapsed / NanosecondsPerMillisecond == duration;
}
}

bool isCanonicalDiagnosticId(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return false;
        } else if (!((value[index] >= '0' && value[index] <= '9') || (value[index] >= 'a' && value[index] <= 'f'))) return false;
    }
    return true;
}

bool isValidConnectionDiagnosticCapabilities(const ConnectionDiagnosticCapabilities& value) noexcept
{
    if (value.version != 1U || value.maximumTotalMilliseconds != ConnectionDiagnosticTotalBudgetMilliseconds ||
        value.maximumStageMilliseconds != ConnectionDiagnosticStageBudgetMilliseconds || value.maximumConcurrentJobs != 1U ||
        (value.supportedStageMask & ~ConnectionDiagnosticAllStagesMask) != 0U ||
        (value.supportedProtocolMask & ~(ConnectionDiagnosticWireGuardMask | ConnectionDiagnosticAmneziaWireGuardMask)) != 0U) return false;
    return value.available ? value.supportedStageMask != 0U && value.supportedProtocolMask != 0U && value.cancellable
        : value.supportedStageMask == 0U && value.supportedProtocolMask == 0U && !value.cancellable;
}

bool isValidConnectionDiagnosticJobStatus(const ConnectionDiagnosticJobStatus& value) noexcept
{
    if (!isCanonicalDiagnosticId(value.job) || value.revision == 0U ||
        value.state < DiagnosticJobState::Running || value.state > DiagnosticJobState::TimedOut ||
        value.protocol > DiagnosticProtocol::AmneziaWireGuard ||
        value.elapsedMilliseconds > ConnectionDiagnosticTotalBudgetMilliseconds ||
        value.timingProvenance != ConnectionDiagnosticTimingProvenance::WindowsQpcSteadyNanoseconds ||
        !value.startedSteadyNanoseconds || *value.startedSteadyNanoseconds < 0 ||
        (value.state == DiagnosticJobState::Running) != !value.completedSteadyNanoseconds) return false;
    if (value.completedSteadyNanoseconds && !validTimestamps(value.startedSteadyNanoseconds,
        value.completedSteadyNanoseconds, value.elapsedMilliseconds, ConnectionDiagnosticTotalBudgetMilliseconds)) return false;
    std::optional<std::int64_t> previousEnd;
    bool previousRunning = false;
    for (std::size_t index = 0U; index < value.stages.size(); ++index) {
        const auto& stage = value.stages[index];
        if (static_cast<std::size_t>(stage.stage) != index || stage.outcome > ConnectionDiagnosticOutcome::Cancelled ||
            stage.reason > ConnectionDiagnosticReason::DrainPending || stage.durationMilliseconds > ConnectionDiagnosticStageBudgetMilliseconds ||
            !validTimestamps(stage.startedSteadyNanoseconds, stage.completedSteadyNanoseconds,
                stage.durationMilliseconds, ConnectionDiagnosticStageBudgetMilliseconds)) return false;
        const bool pending = stage.outcome == ConnectionDiagnosticOutcome::Pending;
        const bool running = stage.outcome == ConnectionDiagnosticOutcome::Running;
        const bool measured = stage.outcome == ConnectionDiagnosticOutcome::Passed || stage.outcome == ConnectionDiagnosticOutcome::Failed ||
            stage.outcome == ConnectionDiagnosticOutcome::TimedOut;
        if (pending && (stage.reason != ConnectionDiagnosticReason::None || stage.startedSteadyNanoseconds || stage.completedSteadyNanoseconds)) return false;
        if (running && (stage.reason != ConnectionDiagnosticReason::None || !stage.startedSteadyNanoseconds || stage.completedSteadyNanoseconds ||
            value.state != DiagnosticJobState::Running)) return false;
        if (measured && (!stage.startedSteadyNanoseconds || !stage.completedSteadyNanoseconds)) return false;
        if ((stage.outcome == ConnectionDiagnosticOutcome::Passed && stage.reason != ConnectionDiagnosticReason::None) ||
            (!pending && !running && stage.outcome != ConnectionDiagnosticOutcome::Passed && stage.reason == ConnectionDiagnosticReason::None)) return false;
        if (value.state == DiagnosticJobState::Completed && (pending || running)) return false;
        if (stage.startedSteadyNanoseconds) {
            if (*stage.startedSteadyNanoseconds < *value.startedSteadyNanoseconds || previousRunning ||
                (previousEnd && *stage.startedSteadyNanoseconds < *previousEnd) ||
                (value.completedSteadyNanoseconds && *stage.startedSteadyNanoseconds > *value.completedSteadyNanoseconds)) return false;
            if (static_cast<std::uint64_t>(*stage.startedSteadyNanoseconds) - static_cast<std::uint64_t>(*value.startedSteadyNanoseconds) >
                ConnectionDiagnosticTotalBudgetMilliseconds * NanosecondsPerMillisecond) return false;
            previousRunning = running;
        }
        if (stage.completedSteadyNanoseconds) {
            if (value.completedSteadyNanoseconds && *stage.completedSteadyNanoseconds > *value.completedSteadyNanoseconds) return false;
            if (static_cast<std::uint64_t>(*stage.completedSteadyNanoseconds) - static_cast<std::uint64_t>(*value.startedSteadyNanoseconds) >
                ConnectionDiagnosticTotalBudgetMilliseconds * NanosecondsPerMillisecond) return false;
            previousEnd = stage.completedSteadyNanoseconds;
        }
    }
    return true;
}

bool isValidConnectionDiagnosticJobResult(const ConnectionDiagnosticJobResult& value) noexcept
{
    if (value.error > ConnectionDiagnosticError::Stopping) return false;
    return value.error == ConnectionDiagnosticError::None ? value.status && isValidConnectionDiagnosticJobStatus(*value.status) : !value.status;
}

LocalAgentWireResponse dispatchConnectionDiagnosticRequest(const LocalAgentWireRequest& request,
    const AuthenticatedDiagnosticActor& actor, IConnectionDiagnosticService* service) noexcept
{
    LocalAgentWireResponse response;
    try {
        response.requestId = request.context.requestId;
        if (request.command < LocalAgentCommand::DiagnosticCapabilities || request.command > LocalAgentCommand::DiagnosticTunnelRoute ||
            !isCanonicalRequestId(request.context.requestId) || !request.context.idempotencyKey.empty() || request.stageProfile ||
            request.sessionSelection || request.openVpnLanConnect || request.splitTunnelPolicy || request.activeIdentity || request.reserveIdentity) {
            response.error = LocalAgentError::InvalidRequest;
            return response;
        }
        if (!actor.alive()) { response.error = LocalAgentError::AuthenticationRequired; return response; }
        if (!service) { response.error = LocalAgentError::CapabilityUnavailable; return response; }
        if (request.command == LocalAgentCommand::DiagnosticCapabilities) {
            if (request.diagnosticOperationId || request.diagnosticJobId) { response.error = LocalAgentError::InvalidRequest; return response; }
            const auto capabilities = service->capabilities();
            if (!isValidConnectionDiagnosticCapabilities(capabilities)) { response.error = LocalAgentError::Rejected; return response; }
            response.diagnosticCapabilities = capabilities;
        } else if (request.command == LocalAgentCommand::DiagnosticTunnelRoute) {
            if (request.diagnosticOperationId || request.diagnosticJobId) { response.error = LocalAgentError::InvalidRequest; return response; }
            auto route = service->diagnosticTunnelRoute(actor);
            response.error = route.error;
            if (route.error == LocalAgentError::None) {
                if (!route.route || !isValidLocalAgentTunnelRoute(*route.route)) response.error = LocalAgentError::Rejected;
                else response.tunnelRoute = std::move(route.route);
            }
        } else {
            ConnectionDiagnosticJobResult result;
            if (request.command == LocalAgentCommand::StartConnectionDiagnostic) {
                if (!request.diagnosticOperationId || request.diagnosticJobId || !isCanonicalDiagnosticId(*request.diagnosticOperationId)) {
                    response.error = LocalAgentError::InvalidRequest; return response;
                }
                result = service->start(actor, *request.diagnosticOperationId);
            } else {
                if (!request.diagnosticJobId || request.diagnosticOperationId || !isCanonicalDiagnosticId(*request.diagnosticJobId)) {
                    response.error = LocalAgentError::InvalidRequest; return response;
                }
                result = request.command == LocalAgentCommand::PollConnectionDiagnostic ? service->poll(actor, *request.diagnosticJobId)
                    : service->cancel(actor, *request.diagnosticJobId);
            }
            if (!isValidConnectionDiagnosticJobResult(result) ||
                (result.succeeded() && request.diagnosticJobId && result.status->job != *request.diagnosticJobId)) {
                response.error = LocalAgentError::Rejected; return response;
            }
            response.diagnosticJob = std::move(result);
        }
        if (!actor.alive()) {
            response.diagnosticCapabilities.reset(); response.diagnosticJob.reset(); response.tunnelRoute.reset();
            response.error = LocalAgentError::AuthenticationRequired;
        }
    } catch (...) {
        response.diagnosticCapabilities.reset(); response.diagnosticJob.reset(); response.tunnelRoute.reset();
        response.error = LocalAgentError::Rejected;
    }
    return response;
}

} // namespace devour::agent
