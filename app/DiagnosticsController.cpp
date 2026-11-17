#include "app/DiagnosticsController.h"

#include "app/ClientLifecycleController.h"

#include <QDateTime>
#include <QVariantMap>

#include <algorithm>
#include <array>
#include <limits>
#include <type_traits>
#include <utility>

namespace devour::app {
namespace {

using State = diagnostics::ConnectionDiagnosticState;
using Stage = client::DiagnosticStage;
using Progress = diagnostics::DiagnosticStageProgress;
using Reason = diagnostics::LocalDiagnosticReason;
constexpr std::array<Stage, 4> Stages{Stage::Dns, Stage::Entry, Stage::Exit, Stage::Connectivity};

QString text(const std::string_view value)
{ return QString::fromLatin1(value.data(), static_cast<qsizetype>(value.size())); }

QString stateCode(const State state)
{
    switch (state) {
    case State::Idle: return QStringLiteral("idle");
    case State::Checking: return QStringLiteral("checking");
    case State::Results: return QStringLiteral("results");
    case State::Preview: return QStringLiteral("preview");
    case State::Sending: return QStringLiteral("sending");
    case State::Ticket: return QStringLiteral("ticket");
    case State::Cancelled: return QStringLiteral("cancelled");
    case State::SendFailed: return QStringLiteral("send_failed");
    case State::ReceiptUnconfirmed: return QStringLiteral("receipt_unconfirmed");
    }
    return QStringLiteral("idle");
}

QString reasonCode(const Reason reason)
{
    switch (reason) {
    case Reason::None: return QStringLiteral("none");
    case Reason::NoActiveSession: return QStringLiteral("no_session");
    case Reason::UnsupportedPlatform: return QStringLiteral("unsupported_platform");
    case Reason::UnsupportedProtocol: return QStringLiteral("unsupported_protocol");
    case Reason::AgentCapabilityUnavailable: return QStringLiteral("capability_unavailable");
    case Reason::StaleObservation: return QStringLiteral("stale");
    case Reason::Cancelled: return QStringLiteral("cancelled");
    case Reason::AccountChanged: return QStringLiteral("account_changed");
    case Reason::RouteChanged: return QStringLiteral("route_changed");
    case Reason::UnprovenBinding: return QStringLiteral("unproven_binding");
    case Reason::InconclusiveProxy: return QStringLiteral("inconclusive_proxy");
    case Reason::PartialFaultDomain: return QStringLiteral("partial_fault_domain");
    case Reason::BudgetExhausted: return QStringLiteral("budget_exhausted");
    case Reason::InvalidObservation: return QStringLiteral("invalid_observation");
    case Reason::NoConsent: return QStringLiteral("no_consent");
    case Reason::PendingOperation: return QStringLiteral("pending_operation");
    case Reason::PendingStoreFailure: return QStringLiteral("storage_failure");
    }
    return QStringLiteral("invalid_observation");
}

bool validState(const State value)
{ return value >= State::Idle && value <= State::ReceiptUnconfirmed; }

bool sameScope(const DiagnosticUiFence& left, const DiagnosticUiFence& right)
{
    return left.accountGeneration == right.accountGeneration && left.deviceGeneration == right.deviceGeneration;
}

bool validTicket(const std::string_view value)
{
    if (value.size() < 15U || value.size() > 35U || value.substr(0, 3) != "RB-") return false;
    return std::ranges::all_of(value.substr(3), [](const char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
    });
}

// Compare ordered ticks without subtracting two signed native durations.
template <typename Clock>
std::optional<std::chrono::milliseconds> futureDelay(const typename Clock::time_point deadline,
    const typename Clock::time_point now)
{
    using Duration = typename Clock::duration;
    static_assert(std::is_integral_v<typename Duration::rep>);
    if (deadline <= now) return {};
    constexpr auto maximum = static_cast<std::uint64_t>((std::numeric_limits<int>::max)() - 1);
    constexpr auto ticksPerSecond = std::chrono::duration_cast<Duration>(std::chrono::seconds{1}).count();
    static_assert(ticksPerSecond > 0);
    const auto ticks = static_cast<std::uint64_t>(deadline.time_since_epoch().count()) -
        static_cast<std::uint64_t>(now.time_since_epoch().count());
    const auto seconds = ticks / static_cast<std::uint64_t>(ticksPerSecond);
    if (seconds > maximum / 1000U) return std::chrono::milliseconds{maximum};
    const auto remainder = ticks % static_cast<std::uint64_t>(ticksPerSecond);
    const auto milliseconds = seconds * 1000U + static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Duration{static_cast<typename Duration::rep>(remainder)}).count());
    return std::chrono::milliseconds{(std::min)(maximum, milliseconds)};
}

} // namespace

DiagnosticsController::DiagnosticsController(DiagnosticsControllerOptions options, QObject* parent)
    : QObject(parent), options_(std::move(options))
{
    expiryTimer_.setSingleShot(true);
    expiryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&expiryTimer_, &QTimer::timeout, this, &DiagnosticsController::reevaluate);
}

DiagnosticsController::DiagnosticsController(ClientLifecycleController& lifecycle,
    DiagnosticsControllerOptions options, QObject* parent)
    : DiagnosticsController(std::move(options), parent)
{
    attached_ = true;
    lifecycle_ = &lifecycle;
    connect(&lifecycle, &ClientLifecycleController::diagnosticsChanged,
        this, &DiagnosticsController::synchronizeLifecycle);
    synchronizeLifecycle();
}

std::chrono::system_clock::time_point DiagnosticsController::wallNow() const noexcept
{
    try { return options_.wallNow ? options_.wallNow() : std::chrono::system_clock::now(); }
    catch (...) { return std::chrono::system_clock::time_point::max(); }
}

std::chrono::steady_clock::time_point DiagnosticsController::steadyNow() const noexcept
{
    try { return options_.steadyNow ? options_.steadyNow() : std::chrono::steady_clock::now(); }
    catch (...) { return std::chrono::steady_clock::time_point::max(); }
}

bool DiagnosticsController::currentScope() const
{
    try {
        if (attached_) return lifecycle_ && lifecycle_->diagnosticsEnabled() &&
            sameScope(snapshot_.fence, lifecycle_->diagnosticsFence());
        return !options_.currentFence || sameScope(snapshot_.fence, options_.currentFence());
    } catch (...) { return false; }
}

bool DiagnosticsController::currentOperation() const
{
    if (!currentScope() || !validState(snapshot_.model.state) ||
        snapshot_.model.generation.account != snapshot_.fence.accountGeneration ||
        snapshot_.model.generation.route != snapshot_.fence.routeGeneration ||
        snapshot_.model.generation.operation != snapshot_.fence.operationGeneration ||
        (cancelledFence_ && *cancelledFence_ == snapshot_.fence)) return false;
    try {
        return attached_ ? lifecycle_->diagnosticsFence() == snapshot_.fence :
            !options_.currentFence || options_.currentFence() == snapshot_.fence;
    } catch (...) { return false; }
}

QString DiagnosticsController::state() const
{
    if (!currentScope()) return QStringLiteral("idle");
    if (!currentOperation()) return snapshot_.model.state == State::Sending &&
        (snapshot_.unresolvedPending || snapshot_.model.pendingOperation)
        ? QStringLiteral("receipt_unconfirmed") : QStringLiteral("cancelled");
    if (pendingCommand_ == PendingCommand::Check) return QStringLiteral("checking");
    if (pendingCommand_ == PendingCommand::Send || pendingCommand_ == PendingCommand::Retry) return QStringLiteral("sending");
    return stateCode(snapshot_.model.state);
}

bool DiagnosticsController::checking() const
{ return currentOperation() && (snapshot_.model.state == State::Checking || pendingCommand_ == PendingCommand::Check); }

bool DiagnosticsController::sending() const
{ return currentOperation() && (snapshot_.model.state == State::Sending || pendingCommand_ == PendingCommand::Send || pendingCommand_ == PendingCommand::Retry); }

bool DiagnosticsController::busy() const
{ return currentOperation() && (checking() || sending() || pendingCommand_ != PendingCommand::None); }

QVariantList DiagnosticsController::stages() const
{
    QVariantList rows;
    const bool current = currentOperation();
    const bool cancelled = currentScope() && cancelledFence_ && *cancelledFence_ == snapshot_.fence;
    for (std::size_t index = 0; index < Stages.size(); ++index) {
        QVariantMap row{{QStringLiteral("stage"), text(client::diagnosticStageCode(Stages[index]))},
            {QStringLiteral("result"), QStringLiteral("waiting")},
            {QStringLiteral("reason"), currentScope() ? QStringLiteral("none") : QStringLiteral("account_changed")},
            {QStringLiteral("durationMs"), QVariant{}}};
        const auto& view = snapshot_.model.stages[index];
        if ((current || cancelled && view.progress == Progress::Complete) && view.stage == Stages[index]) {
            row[QStringLiteral("reason")] = reasonCode(view.reason);
            if (view.progress == Progress::Running && !view.check) row[QStringLiteral("result")] = QStringLiteral("running");
            else if (view.progress == Progress::Complete && view.check && view.check->stage == Stages[index] &&
                view.check->durationMs <= 300000U && client::diagnosticCheckConsistent(*view.check)) {
                row[QStringLiteral("result")] = text(client::diagnosticResultCode(view.check->result));
                row[QStringLiteral("durationMs")] = static_cast<int>(view.check->durationMs);
            } else if (view.progress != Progress::Waiting || view.check) {
                row[QStringLiteral("result")] = QStringLiteral("skipped");
                row[QStringLiteral("reason")] = QStringLiteral("invalid_observation");
            }
        } else if (cancelled) {
            row[QStringLiteral("result")] = QStringLiteral("skipped");
            row[QStringLiteral("reason")] = QStringLiteral("cancelled");
        } else if (current && (view.progress != Progress::Waiting || view.check)) {
            row[QStringLiteral("result")] = QStringLiteral("skipped");
            row[QStringLiteral("reason")] = QStringLiteral("invalid_observation");
        }
        rows.push_back(row);
    }
    return rows;
}

QString DiagnosticsController::runningStage() const
{
    if (!checking()) return {};
    for (std::size_t index = 0; index < Stages.size(); ++index) {
        const auto& view = snapshot_.model.stages[index];
        if (view.stage == Stages[index] && view.progress == Progress::Running && !view.check)
            return text(client::diagnosticStageCode(view.stage));
    }
    return {};
}

bool DiagnosticsController::validPreview() const
{
    return currentOperation() && snapshot_.preview && snapshot_.preview->revision() != 0U &&
        snapshot_.preview->revision() == snapshot_.model.previewRevision &&
        snapshot_.preview->fence() == snapshot_.fence && snapshot_.preview->includeCounters() == includeCounters_ &&
        !snapshot_.preview->canonicalBody().empty() && snapshot_.preview->canonicalBody().size() <= 32768U;
}

QString DiagnosticsController::preview() const
{
    if (!validPreview()) return {};
    const auto value = snapshot_.preview->canonicalBody();
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

QString DiagnosticsController::previewRevision() const
{ return validPreview() ? QString::number(snapshot_.preview->revision()) : QString{}; }

bool DiagnosticsController::previewAvailable() const { return validPreview(); }
bool DiagnosticsController::includeCounters() const noexcept { return includeCounters_; }

bool DiagnosticsController::consent() const
{
    return consentChecked_ && validPreview() && consentFence_ && *consentFence_ == snapshot_.fence &&
        consentRevision_ == snapshot_.preview->revision() && consentBody_ == snapshot_.preview->canonicalBody();
}

bool DiagnosticsController::canCheck() const
{
    return currentOperation() && (attached_ || options_.dispatch) && snapshot_.checkAvailable &&
        !busy() && !pending();
}

bool DiagnosticsController::canPreparePreview() const
{
    return currentOperation() && (attached_ || options_.dispatch) && snapshot_.previewPreparationAvailable &&
        !busy() && !pending() && snapshot_.model.state != State::Ticket;
}

bool DiagnosticsController::pending() const
{ return currentScope() && (snapshot_.unresolvedPending || snapshot_.model.pendingOperation); }

bool DiagnosticsController::canSend() const
{
    return currentOperation() && (attached_ || options_.dispatch) && !busy() && !pending() &&
        snapshot_.model.state == State::Preview && snapshot_.authenticatedSubmissionAvailable && consent();
}

bool DiagnosticsController::canRetry() const
{
    return currentOperation() && (attached_ || options_.dispatch) && !busy() && pending() &&
        snapshot_.authenticatedSubmissionAvailable && consent() &&
        (snapshot_.model.state == State::Preview || snapshot_.model.state == State::SendFailed ||
            snapshot_.model.state == State::ReceiptUnconfirmed) &&
        snapshot_.error != DiagnosticUiError::IdempotencyConflict && snapshot_.error != DiagnosticUiError::InvalidPackage &&
        snapshot_.error != DiagnosticUiError::UnsupportedUploadProtocol &&
        (!snapshot_.retryNotBefore || steadyNow() >= *snapshot_.retryNotBefore);
}

bool DiagnosticsController::canCancel() const
{ return currentOperation() && (checking() || sending()); }

bool DiagnosticsController::canDiscardPending() const
{ return currentOperation() && (attached_ || options_.dispatch) && !busy() && pending() && validPreview(); }

bool DiagnosticsController::validReceipt() const
{
    return currentOperation() && snapshot_.model.state == State::Ticket && snapshot_.receipt &&
        snapshot_.receipt->fence() == snapshot_.fence && validTicket(snapshot_.receipt->ticket()) &&
        snapshot_.receipt->retentionExpiresAt() > wallNow() &&
        snapshot_.receipt->retentionDeadline() > steadyNow() && retainedDeadline_ &&
        *retainedDeadline_ > steadyNow();
}

QString DiagnosticsController::ticket() const
{
    if (!currentOperation() || snapshot_.model.state != State::Ticket || !snapshot_.receipt ||
        snapshot_.receipt->fence() != snapshot_.fence || !validTicket(snapshot_.receipt->ticket())) return {};
    return text(snapshot_.receipt->ticket());
}

QVariant DiagnosticsController::retentionUntil() const
{
    if (ticket().isEmpty()) return {};
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(snapshot_.receipt->retentionExpiresAt().time_since_epoch()).count();
    return QDateTime::fromSecsSinceEpoch(seconds, Qt::UTC);
}

bool DiagnosticsController::receiptHistorical() const
{ return !ticket().isEmpty() && (snapshot_.receipt->historical() || !validReceipt()); }

bool DiagnosticsController::canCopyTicket() const
{ return static_cast<bool>(options_.copyTicket) && validReceipt(); }

QString DiagnosticsController::error() const
{
    if (localError_ != QStringLiteral("none")) return localError_;
    if (!currentScope()) return attached_ && (!lifecycle_ || !lifecycle_->diagnosticsEnabled())
        ? QStringLiteral("capability_unavailable") : QStringLiteral("session_changed");
    if (!currentOperation()) return cancelledFence_ && *cancelledFence_ == snapshot_.fence
        ? QStringLiteral("cancelled") : QStringLiteral("session_changed");
    return text(diagnosticUiErrorCode(snapshot_.error));
}

void DiagnosticsController::resetConsent()
{ consentChecked_ = false; consentRevision_ = 0; consentBody_.clear(); consentFence_.reset(); }

void DiagnosticsController::open(const Source source)
{
    switch (source) {
    case Source::Connection: case Source::Notices: case Source::ServerStatus: break;
    default: return;
    }
    resetConsent();
    emit changed();
}

void DiagnosticsController::setConsent(const bool checked)
{
    resetConsent();
    if (checked && validPreview() && !busy() && (snapshot_.model.state == State::Preview ||
        snapshot_.model.state == State::SendFailed || snapshot_.model.state == State::ReceiptUnconfirmed)) {
        consentChecked_ = true;
        consentRevision_ = snapshot_.preview->revision();
        consentBody_ = snapshot_.preview->canonicalBody();
        consentFence_ = snapshot_.fence;
    }
    emit changed();
}

void DiagnosticsController::setIncludeCounters(const bool included)
{
    if (included == includeCounters_ || busy() || pending()) return;
    includeCounters_ = included;
    resetConsent();
    emit changed();
}

bool DiagnosticsController::dispatch(const DiagnosticUiCommand& command, const PendingCommand pendingCommand)
{
    if (dispatching_ || !currentScope()) return false;
    pendingCommand_ = pendingCommand;
    dispatching_ = true;
    const QPointer<DiagnosticsController> guard(this);
    bool accepted = false;
    try {
        if (attached_) accepted = lifecycle_ && lifecycle_->requestDiagnostics(command);
        else {
            const auto callback = options_.dispatch;
            accepted = callback && callback(command);
        }
    }
    catch (...) { accepted = false; }
    if (!guard) return false;
    dispatching_ = false;
    if (!accepted) {
        pendingCommand_ = PendingCommand::None;
        localError_ = QStringLiteral("capability_unavailable");
    } else localError_ = QStringLiteral("none");
    emit changed();
    return accepted;
}

void DiagnosticsController::startCheck()
{
    if (!canCheck()) return;
    resetConsent();
    static_cast<void>(dispatch(StartDiagnosticCheck{snapshot_.fence}, PendingCommand::Check));
}

void DiagnosticsController::preparePreview()
{
    if (!canPreparePreview()) return;
    resetConsent();
    static_cast<void>(dispatch(PrepareDiagnosticPreview{snapshot_.fence, includeCounters_}, PendingCommand::Preview));
}

bool DiagnosticsController::send()
{
    if (!canSend()) return false;
    const ConfirmDiagnosticSubmission command{snapshot_.fence, consentRevision_, true};
    resetConsent();
    return dispatch(command, PendingCommand::Send);
}

bool DiagnosticsController::retry()
{
    if (!canRetry()) return false;
    const RetryDiagnosticSubmission command{snapshot_.fence, consentRevision_, true};
    resetConsent();
    return dispatch(command, PendingCommand::Retry);
}

void DiagnosticsController::cancel()
{
    resetConsent();
    if (!canCancel()) { emit changed(); return; }
    const auto fence = snapshot_.fence;
    cancelledFence_ = fence;
    // Publication is fenced immediately. Root signals stop without waiting
    // behind the blocking POST; only its request owner touches native handles.
    static_cast<void>(dispatch(CancelDiagnosticUiOperation{fence}, PendingCommand::Cancel));
}

void DiagnosticsController::close()
{ cancel(); }

bool DiagnosticsController::discardPending(const bool acknowledged)
{
    if (!acknowledged || !canDiscardPending()) return false;
    const DiscardPendingDiagnostics command{snapshot_.fence, snapshot_.preview->revision(), true};
    resetConsent();
    return dispatch(command, PendingCommand::Discard);
}

bool DiagnosticsController::copyTicket()
{
    if (!canCopyTicket()) return false;
    const QString value = ticket();
    const QPointer<DiagnosticsController> guard(this);
    bool copied = false;
    try {
        const auto callback = options_.copyTicket;
        copied = callback && callback(value);
    } catch (...) { copied = false; }
    if (!guard) return false;
    localError_ = copied ? QStringLiteral("none") : QStringLiteral("clipboard_unavailable");
    emit changed();
    return copied;
}

void DiagnosticsController::setSnapshot(DiagnosticUiSnapshot snapshot)
{
    // A stale callback must not replace the successor's data, consent or busy
    // command. Root adopts an authoritative result's fence before emitting.
    try {
        if (attached_) {
            if (!lifecycle_ || snapshot.fence != lifecycle_->diagnosticsFence()) return;
        } else if (options_.currentFence && snapshot.fence != options_.currentFence()) return;
    } catch (...) { return; }
    if (sameScope(snapshot.fence, snapshot_.fence) && snapshot.fence.routeGeneration == snapshot_.fence.routeGeneration &&
        snapshot.fence.operationGeneration < snapshot_.fence.operationGeneration) return;
    if (cancelledFence_ && snapshot.fence == *cancelledFence_) return;
    const bool scopeChanged = !sameScope(snapshot.fence, snapshot_.fence);
    const bool previewChanged = snapshot.fence != snapshot_.fence || snapshot.preview.has_value() != snapshot_.preview.has_value() ||
        (snapshot.preview && snapshot_.preview && (snapshot.preview->revision() != snapshot_.preview->revision() ||
            snapshot.preview->canonicalBody() != snapshot_.preview->canonicalBody() ||
            snapshot.preview->includeCounters() != snapshot_.preview->includeCounters()));
    if (previewChanged || (snapshot.model.state != State::Preview && snapshot.model.state != State::SendFailed &&
        snapshot.model.state != State::ReceiptUnconfirmed)) resetConsent();
    if (scopeChanged) { retainedTicket_.clear(); retainedExpiry_.reset(); retainedDeadline_.reset(); }
    if (snapshot.receipt) {
        const auto& receipt = *snapshot.receipt;
        const bool sameReceipt = retainedTicket_ == receipt.ticket() && retainedExpiry_ && *retainedExpiry_ == receipt.retentionExpiresAt();
        retainedDeadline_ = sameReceipt && retainedDeadline_ ? (std::min)(*retainedDeadline_, receipt.retentionDeadline()) : receipt.retentionDeadline();
        retainedTicket_ = receipt.ticket();
        retainedExpiry_ = receipt.retentionExpiresAt();
    }
    snapshot_ = std::move(snapshot);
    if (previewChanged && snapshot_.preview) includeCounters_ = snapshot_.preview->includeCounters();
    pendingCommand_ = PendingCommand::None;
    if (cancelledFence_ && snapshot_.fence != *cancelledFence_) cancelledFence_.reset();
    localError_ = QStringLiteral("none");
    scheduleExpiry();
    emit changed();
}

void DiagnosticsController::synchronizeLifecycle()
{ if (lifecycle_) setSnapshot(lifecycle_->diagnosticsSnapshot()); }

void DiagnosticsController::reevaluate()
{
    if (!currentOperation() || !validPreview()) resetConsent();
    scheduleExpiry();
    emit changed();
}

void DiagnosticsController::scheduleExpiry()
{
    expiryTimer_.stop();
    std::optional<std::chrono::milliseconds> delay;
    const auto include = [&delay](const std::optional<std::chrono::milliseconds> candidate) {
        if (candidate && (!delay || *candidate < *delay)) delay = candidate;
    };
    if (currentOperation() && snapshot_.receipt) {
        include(futureDelay<std::chrono::system_clock>(snapshot_.receipt->retentionExpiresAt(), wallNow()));
        include(futureDelay<std::chrono::steady_clock>(snapshot_.receipt->retentionDeadline(), steadyNow()));
        if (retainedDeadline_) include(futureDelay<std::chrono::steady_clock>(*retainedDeadline_, steadyNow()));
    }
    if (currentOperation() && snapshot_.retryNotBefore) include(futureDelay<std::chrono::steady_clock>(*snapshot_.retryNotBefore, steadyNow()));
    if (delay) expiryTimer_.start(static_cast<int>(delay->count()) + 1);
}

} // namespace devour::app
