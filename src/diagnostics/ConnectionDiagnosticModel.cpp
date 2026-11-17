#include "diagnostics/ConnectionDiagnosticModel.h"

#include <algorithm>
#include <limits>
#include <ranges>
#include <utility>

namespace devour::diagnostics {
namespace {
using Time = std::chrono::steady_clock::time_point;
using State = ConnectionDiagnosticState;
using Reason = LocalDiagnosticReason;
using PackageError = client::DiagnosticsPackageError;
constexpr std::array Stages{client::DiagnosticStage::Dns, client::DiagnosticStage::Entry,
    client::DiagnosticStage::Exit, client::DiagnosticStage::Connectivity};
std::optional<Time> addBudget(const Time start, const std::chrono::milliseconds delta) noexcept
{
    if (delta.count() <= 0 || delta > std::chrono::milliseconds(15000)) return std::nullopt;
    const auto native = std::chrono::duration_cast<Time::duration>(delta);
    if (native <= Time::duration::zero() || start > Time::max() - native) return std::nullopt;
    return start + native;
}
bool validReason(const Reason reason) noexcept
{ return static_cast<unsigned>(reason) <= static_cast<unsigned>(Reason::PendingStoreFailure); }
bool positiveEvidence(const client::DiagnosticStage stage, const DiagnosticEvidence evidence) noexcept
{
    switch (stage) {
    case client::DiagnosticStage::Dns: return evidence == DiagnosticEvidence::BoundDns;
    case client::DiagnosticStage::Entry: return evidence == DiagnosticEvidence::AuthenticatedEngineHandshakePeerRx;
    case client::DiagnosticStage::Exit: return evidence == DiagnosticEvidence::BoundEgress;
    case client::DiagnosticStage::Connectivity: return evidence == DiagnosticEvidence::BoundHttps204;
    case client::DiagnosticStage::Api: return evidence == DiagnosticEvidence::FreshAuthenticatedApi;
    }
    return false;
}
} // namespace

ConnectionDiagnosticModel::ConnectionDiagnosticModel() { resetStages(); }
const ConnectionDiagnosticSnapshot& ConnectionDiagnosticModel::snapshot() const noexcept { return snapshot_; }
bool ConnectionDiagnosticModel::sameContext(const DiagnosticSessionContext& context) const noexcept
{
    return context.accountGeneration == context_.accountGeneration && context.routeGeneration == context_.routeGeneration &&
        context.protocol == context_.protocol && context.enrolledAccountAvailable == context_.enrolledAccountAvailable;
}
bool ConnectionDiagnosticModel::nextGeneration() noexcept
{
    if (snapshot_.generation.operation == (std::numeric_limits<std::uint64_t>::max)()) return false;
    ++snapshot_.generation.operation;
    return true;
}
void ConnectionDiagnosticModel::invalidateConsent() noexcept
{ snapshot_.consentChecked = false; snapshot_.consentRevision = 0U; }
void ConnectionDiagnosticModel::resetStages() noexcept
{
    for (std::size_t i = 0; i < Stages.size(); ++i) snapshot_.stages[i] = {.stage = Stages[i]};
    nextStage_ = 0U; activeStage_.reset(); previousCompletion_.reset();
}
std::optional<Time> ConnectionDiagnosticModel::runDeadline() const noexcept { return runDeadline_; }
bool ConnectionDiagnosticModel::beginCheck(const DiagnosticSessionContext& context, const Time now, const DiagnosticProbeBudget budget)
{
    if (snapshot_.state == State::Checking || snapshot_.state == State::Sending || pending_ ||
        budget.total.count() <= 0 || budget.total > std::chrono::milliseconds(15000) ||
        budget.perStage.count() <= 0 || budget.perStage > std::chrono::milliseconds(3000) || budget.perStage > budget.total ||
        static_cast<unsigned>(context.protocol) > static_cast<unsigned>(LocalDiagnosticProtocol::Unknown)) return false;
    const auto deadline = addBudget(now, budget.total);
    if (!deadline || !nextGeneration()) return false;
    context_ = context; budget_ = budget;
    snapshot_.generation.account = context.accountGeneration; snapshot_.generation.route = context.routeGeneration;
    snapshot_.state = State::Checking; snapshot_.reason = Reason::None;
    snapshot_.pendingOperation = false; invalidateConsent(); resetStages(); preview_.reset();
    runStart_ = now; runDeadline_ = deadline;
    return true;
}
std::optional<DiagnosticProbeRequest> ConnectionDiagnosticModel::beginNextStage(const DiagnosticSessionContext& context, const Time now)
{
    if (snapshot_.state != State::Checking || !sameContext(context) || activeStage_ || nextStage_ >= 4U ||
        !runStart_ || !runDeadline_ || now < *runStart_ || now >= *runDeadline_ ||
        (previousCompletion_ && now < *previousCompletion_)) return std::nullopt;
    const auto deadline = addBudget(now, budget_.perStage);
    if (!deadline) return std::nullopt;
    activeStage_ = DiagnosticProbeRequest{snapshot_.generation, Stages[nextStage_], now, std::min(*deadline, *runDeadline_)};
    snapshot_.stages[nextStage_].progress = DiagnosticStageProgress::Running;
    return activeStage_;
}
bool ConnectionDiagnosticModel::observeImpl(const DiagnosticProbeObservation& observation, const DiagnosticSessionContext& context,
    const Time now, const bool retrospective)
{
    if (snapshot_.state != State::Checking || !sameContext(context) || observation.generation != snapshot_.generation ||
        nextStage_ >= 4U || observation.stage != Stages[nextStage_] || !validReason(observation.reason) || !runStart_ || !runDeadline_ ||
        now < *runStart_ || now > *runDeadline_ || observation.startedAt < *runStart_ || observation.startedAt >= *runDeadline_ ||
        observation.completedAt < observation.startedAt || observation.completedAt > now || observation.completedAt > *runDeadline_ ||
        (previousCompletion_ && observation.startedAt < *previousCompletion_)) return false;
    DiagnosticProbeRequest request;
    if (retrospective) {
        if (activeStage_) return false;
        const auto deadline = addBudget(observation.startedAt, budget_.perStage);
        if (!deadline) return false;
        request = {snapshot_.generation, observation.stage, observation.startedAt, std::min(*deadline, *runDeadline_)};
    } else {
        if (!activeStage_ || activeStage_->startedAt != observation.startedAt) return false;
        request = *activeStage_;
    }
    if (!observation.actuallyStarted && (observation.result != client::DiagnosticResult::Skipped ||
        observation.completedAt != observation.startedAt)) return false;
    if (observation.result == client::DiagnosticResult::Ok) {
        if (!observation.actuallyStarted || observation.reason != Reason::None ||
            !positiveEvidence(observation.stage, observation.evidence) || observation.completedAt > request.deadline) return false;
    } else if (observation.evidence != DiagnosticEvidence::None) return false;
    if (observation.result == client::DiagnosticResult::Timeout) {
        if (!observation.actuallyStarted || observation.completedAt < request.deadline) return false;
    } else if (observation.result == client::DiagnosticResult::Failed) {
        if (!observation.actuallyStarted || observation.completedAt > request.deadline) return false;
    }
    // Validated endpoints are within the <=15s run window, so this native
    // duration subtraction cannot overflow even near clock min/max.
    const auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(observation.completedAt - observation.startedAt).count();
    if (duration < 0 || duration > 300000) return false;
    const client::DiagnosticCheck check{observation.stage, observation.result, observation.error, static_cast<std::uint32_t>(duration)};
    if (!client::diagnosticCheckConsistent(check)) return false;
    snapshot_.stages[nextStage_] = {observation.stage, DiagnosticStageProgress::Complete, check, observation.reason};
    ++nextStage_; previousCompletion_ = observation.completedAt; activeStage_.reset();
    if (nextStage_ == 4U) snapshot_.state = State::Results;
    return true;
}
bool ConnectionDiagnosticModel::observe(const DiagnosticProbeObservation& observation, const DiagnosticSessionContext& context, const Time now)
{ return observeImpl(observation, context, now, false); }
bool ConnectionDiagnosticModel::observeRetrospective(const DiagnosticProbeObservation& observation, const DiagnosticSessionContext& context, const Time now)
{ return observeImpl(observation, context, now, true); }
std::optional<DiagnosticGeneration> ConnectionDiagnosticModel::cancelCheck(const Reason reason, const Time now)
{
    static_cast<void>(now);
    if (snapshot_.state != State::Checking || !validReason(reason) || reason == Reason::None) return std::nullopt;
    const auto old = snapshot_.generation;
    static_cast<void>(nextGeneration());
    for (auto& view : snapshot_.stages) if (view.progress != DiagnosticStageProgress::Complete)
        view = {view.stage, DiagnosticStageProgress::Complete,
            client::DiagnosticCheck{view.stage, client::DiagnosticResult::Skipped, client::DiagnosticError::None, 0U}, reason};
    activeStage_.reset(); snapshot_.state = State::Cancelled; snapshot_.reason = reason; invalidateConsent();
    return old;
}
std::optional<DiagnosticGeneration> ConnectionDiagnosticModel::budgetExpired(const Time now)
{
    if (snapshot_.state != State::Checking || !runDeadline_ || now < *runDeadline_) return std::nullopt;
    return cancelCheck(Reason::BudgetExhausted, now);
}
void ConnectionDiagnosticModel::contextChanged(const DiagnosticSessionContext& context, const Time now)
{
    if (sameContext(context)) return;
    const bool accountChanged = context.accountGeneration != context_.accountGeneration;
    if (snapshot_.state == State::Checking) static_cast<void>(cancelCheck(accountChanged ? Reason::AccountChanged : Reason::RouteChanged, now));
    else if (snapshot_.state == State::Sending) static_cast<void>(cancelSubmission(true, now));
    else static_cast<void>(nextGeneration());
    // A durable original-account record is owned by runtime/store. Drop the
    // local copy on combined account/device switch rather than rebinding it.
    if (accountChanged) { pending_.reset(); pendingDurable_ = false; snapshot_.pendingOperation = false; }
    context_ = context; snapshot_.generation.account = context.accountGeneration; snapshot_.generation.route = context.routeGeneration;
    preview_.reset(); invalidateConsent(); postStarted_ = false; pendingScopeCurrent_ = true;
    snapshot_.state = pending_ ? State::ReceiptUnconfirmed : State::Idle;
    snapshot_.reason = accountChanged ? Reason::AccountChanged : Reason::RouteChanged;
    resetStages(); runStart_.reset(); runDeadline_.reset();
}
client::DiagnosticsPackageSerialization ConnectionDiagnosticModel::preparePreview(const client::DiagnosticPlatform platform,
    const profile::SemanticVersion version, const std::optional<client::DiagnosticCounters> counters)
{
    if (snapshot_.state == State::Checking || snapshot_.state == State::Sending ||
        snapshot_.state == State::Ticket || snapshot_.previewRevision == (std::numeric_limits<std::uint64_t>::max)()) return {.error = PackageError::InvalidState};
    const auto protocol = diagnosticUploadProtocol(context_.protocol);
    if (!protocol) return {.error = PackageError::UnsupportedProtocol};
    client::DiagnosticsPackage package{platform, version, *protocol, {}, counters};
    for (const auto& view : snapshot_.stages) {
        if (view.check) package.checks.push_back(*view.check);
        else if (snapshot_.state == State::Results || view.progress != DiagnosticStageProgress::Waiting)
            return {.error = PackageError::InvalidState};
    }
    auto serialized = client::serializeDiagnosticsPackage(package);
    if (!serialized.accepted()) return serialized;
    if (pending_ && *serialized.canonicalBody != pending_->canonicalBody()) return {.error = PackageError::PendingOperation};
    preview_ = std::move(package); ++snapshot_.previewRevision; invalidateConsent(); snapshot_.state = State::Preview;
    snapshot_.reason = Reason::None;
    return serialized;
}
bool ConnectionDiagnosticModel::setConsent(const bool checked, const std::uint64_t revision)
{
    if (snapshot_.state != State::Preview || !preview_ || revision == 0U || revision != snapshot_.previewRevision) return false;
    snapshot_.consentChecked = checked; snapshot_.consentRevision = checked ? revision : 0U;
    return true;
}
client::DiagnosticsRequestPreparation ConnectionDiagnosticModel::beginSubmission(const client::DiagnosticsIdempotencyKey& key,
    const DiagnosticSessionContext& context)
{
    if (snapshot_.state != State::Preview || !sameContext(context) || !context.enrolledAccountAvailable || !preview_) return {.error = PackageError::InvalidState};
    if (!snapshot_.consentChecked || snapshot_.consentRevision != snapshot_.previewRevision) return {.error = PackageError::MissingConsent};
    auto prepared = client::prepareDiagnosticsRequest(*preview_, key);
    if (!prepared.accepted()) return prepared;
    if (pending_ && (!pendingScopeCurrent_ || pending_->canonicalBody() != prepared.request->canonicalBody() ||
        pending_->idempotencyKey().value() != key.value() || pending_->requestDigest() != prepared.request->requestDigest()))
        return {.error = PackageError::PendingOperation};
    if (!nextGeneration()) return {.error = PackageError::InvalidState};
    if (!pending_) { pending_ = prepared.request; pendingDurable_ = false; }
    snapshot_.pendingOperation = true; snapshot_.state = State::Sending; snapshot_.reason = Reason::None;
    postStarted_ = false;
    return prepared;
}
bool ConnectionDiagnosticModel::pendingPersisted(const DiagnosticGeneration generation, const bool success)
{
    if (snapshot_.state != State::Sending || generation != snapshot_.generation || !pending_ || postStarted_) return false;
    if (!success) { pendingDurable_ = false; snapshot_.state = State::SendFailed; snapshot_.reason = Reason::PendingStoreFailure; invalidateConsent(); return true; }
    pendingDurable_ = true;
    return true;
}
std::optional<client::PreparedDiagnosticsRequest> ConnectionDiagnosticModel::beginPostAttempt(const DiagnosticGeneration generation,
    const DiagnosticSessionContext& context)
{
    if (snapshot_.state != State::Sending || generation != snapshot_.generation || !sameContext(context) ||
        !context.enrolledAccountAvailable || !pending_ || !pendingDurable_ || !pendingScopeCurrent_ || postStarted_) return std::nullopt;
    postStarted_ = true;
    return pending_;
}
bool ConnectionDiagnosticModel::finishSubmission(const DiagnosticGeneration generation, const client::DiagnosticsReceiptAcceptance& receipt,
    const bool deliveryMayHaveOccurred)
{
    if (snapshot_.state != State::Sending || generation != snapshot_.generation || !pending_ || !pendingDurable_ || !postStarted_) return false;
    invalidateConsent();
    if (receipt.accepted() && receipt.ticket->requestDigest == pending_->requestDigest()) {
        snapshot_.state = State::Ticket; snapshot_.pendingOperation = false; snapshot_.reason = Reason::None;
        pending_.reset(); preview_.reset(); pendingDurable_ = false; postStarted_ = false;
    } else {
        snapshot_.state = deliveryMayHaveOccurred || receipt.error == client::DiagnosticsReceiptError::ReceiptExpired || receipt.accepted()
            ? State::ReceiptUnconfirmed : State::SendFailed;
        snapshot_.reason = receipt.accepted() ? Reason::InvalidObservation : Reason::None;
        postStarted_ = false;
    }
    return true;
}
std::optional<DiagnosticGeneration> ConnectionDiagnosticModel::cancelSubmission(const bool deliveryMayHaveOccurred, const Time now)
{
    static_cast<void>(now);
    if (snapshot_.state != State::Sending || !pending_) return std::nullopt;
    const auto old = snapshot_.generation;
    static_cast<void>(nextGeneration());
    snapshot_.state = deliveryMayHaveOccurred || postStarted_ ? State::ReceiptUnconfirmed : State::SendFailed;
    snapshot_.reason = Reason::Cancelled; invalidateConsent(); postStarted_ = false;
    return old;
}
bool ConnectionDiagnosticModel::restorePending(const client::PreparedDiagnosticsRequest& request, const DiagnosticSessionContext& context)
{
    if (snapshot_.state == State::Checking || snapshot_.state == State::Sending || !context.enrolledAccountAvailable ||
        snapshot_.previewRevision == (std::numeric_limits<std::uint64_t>::max)()) return false;
    const auto validated = client::prepareDiagnosticsRequest(request.package(), request.idempotencyKey());
    if (!validated.accepted() || validated.request->canonicalBody() != request.canonicalBody() || validated.request->requestDigest() != request.requestDigest()) return false;
    if (pending_ && (context.accountGeneration != context_.accountGeneration || pending_->canonicalBody() != request.canonicalBody() ||
        pending_->idempotencyKey().value() != request.idempotencyKey().value())) return false;
    if (!nextGeneration()) return false;
    context_ = context; snapshot_.generation.account = context.accountGeneration; snapshot_.generation.route = context.routeGeneration;
    pending_ = request; pendingDurable_ = true; pendingScopeCurrent_ = true; postStarted_ = false; preview_ = request.package();
    resetStages();
    for (auto& view : snapshot_.stages) for (const auto& check : request.package().checks)
        if (view.stage == check.stage && !view.check) view = {view.stage, DiagnosticStageProgress::Complete, check, Reason::None};
    snapshot_.state = State::Preview; snapshot_.pendingOperation = true; snapshot_.reason = Reason::None;
    ++snapshot_.previewRevision; invalidateConsent(); runStart_.reset(); runDeadline_.reset();
    return true;
}
bool ConnectionDiagnosticModel::resumePendingPreview(const DiagnosticSessionContext& context, const std::uint64_t revision)
{
    if ((snapshot_.state != State::SendFailed && snapshot_.state != State::ReceiptUnconfirmed) || !sameContext(context) ||
        !pending_ || !preview_ || revision == 0U || revision != snapshot_.previewRevision) return false;
    const auto body = client::serializeDiagnosticsPackage(*preview_);
    if (!body.accepted() || *body.canonicalBody != pending_->canonicalBody()) return false;
    snapshot_.state = State::Preview; snapshot_.reason = Reason::None; invalidateConsent();
    return true;
}
bool ConnectionDiagnosticModel::restorePreviouslyAccepted(const client::DiagnosticsTicket& ticket, const DiagnosticSessionContext& context)
{
    if (snapshot_.state == State::Checking || snapshot_.state == State::Sending || !context.enrolledAccountAvailable ||
        ticket.version == 0U || ticket.ticket.size() < 15U || ticket.ticket.size() > 35U || !ticket.ticket.starts_with("RB-") ||
        !std::ranges::all_of(std::string_view(ticket.ticket).substr(3U), [](const char c) {
            return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); }) ||
        (pending_ && (context.accountGeneration != context_.accountGeneration || pending_->requestDigest() != ticket.requestDigest))) return false;
    if (!nextGeneration()) return false;
    context_ = context; snapshot_.generation.account = context.accountGeneration; snapshot_.generation.route = context.routeGeneration;
    pending_.reset(); pendingDurable_ = false; pendingScopeCurrent_ = true; postStarted_ = false; preview_.reset();
    snapshot_.state = State::Ticket; snapshot_.pendingOperation = false; snapshot_.reason = Reason::None;
    invalidateConsent(); resetStages(); runStart_.reset(); runDeadline_.reset();
    return true;
}
bool ConnectionDiagnosticModel::discardPending(const DiagnosticSessionContext& context)
{
    if (snapshot_.state == State::Checking || snapshot_.state == State::Sending || !sameContext(context) || !pending_ || !nextGeneration()) return false;
    pending_.reset(); pendingDurable_ = false; pendingScopeCurrent_ = true; postStarted_ = false; preview_.reset();
    snapshot_.state = State::Idle; snapshot_.pendingOperation = false; snapshot_.reason = Reason::None;
    invalidateConsent(); resetStages(); runStart_.reset(); runDeadline_.reset();
    return true;
}
std::optional<client::DiagnosticUploadProtocol> diagnosticUploadProtocol(const LocalDiagnosticProtocol value) noexcept
{
    switch (value) {
    case LocalDiagnosticProtocol::None: return client::DiagnosticUploadProtocol::None;
    case LocalDiagnosticProtocol::WireGuard: return client::DiagnosticUploadProtocol::WireGuard;
    case LocalDiagnosticProtocol::AmneziaWg: return client::DiagnosticUploadProtocol::AmneziaWg;
    case LocalDiagnosticProtocol::Hysteria2: case LocalDiagnosticProtocol::Xray: case LocalDiagnosticProtocol::Unknown: return std::nullopt;
    }
    return std::nullopt;
}
} // namespace devour::diagnostics
