#include "app/DiagnosticsController.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QJsonDocument>
#include <QTimer>

#include <chrono>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace devour::app;
using State = devour::diagnostics::ConnectionDiagnosticState;
using Progress = devour::diagnostics::DiagnosticStageProgress;
using Reason = devour::diagnostics::LocalDiagnosticReason;
using Stage = devour::client::DiagnosticStage;
using Result = devour::client::DiagnosticResult;
using Error = devour::client::DiagnosticError;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

struct Clock {
    std::chrono::system_clock::time_point wall{std::chrono::seconds{1800000000}};
    std::chrono::steady_clock::time_point steady{std::chrono::seconds{1000}};
};

DiagnosticUiSnapshot base(const DiagnosticUiFence fence = {1, 2, 3, 4}, const State state = State::Idle)
{
    DiagnosticUiSnapshot result;
    devour::diagnostics::ConnectionDiagnosticModel model;
    result.model = model.snapshot();
    result.fence = fence;
    result.model.generation = {fence.accountGeneration, fence.routeGeneration, fence.operationGeneration};
    result.model.state = state;
    result.checkAvailable = result.previewPreparationAvailable = result.authenticatedSubmissionAvailable = true;
    return result;
}

devour::client::DiagnosticsPackage package(const bool counters = false)
{
    devour::client::DiagnosticsPackage result;
    result.platform = devour::client::DiagnosticPlatform::Windows;
    result.appVersion = {0, 3, 47};
    result.protocol = devour::client::DiagnosticUploadProtocol::WireGuard;
    result.checks = {{Stage::Dns, Result::Ok, Error::None, 7},
        {Stage::Entry, Result::Ok, Error::None, 2},
        {Stage::Exit, Result::Skipped, Error::None, 0},
        {Stage::Connectivity, Result::Skipped, Error::None, 0}};
    if (counters) result.counters = devour::client::DiagnosticCounters{1024, 512, 3};
    return result;
}

DiagnosticUiSnapshot preview(const DiagnosticUiFence fence = {1, 2, 3, 4}, const std::uint64_t revision = 1,
    const bool counters = false, const State state = State::Preview)
{
    auto result = base(fence, state);
    result.model.previewRevision = revision;
    const auto serialized = devour::client::serializeDiagnosticsPackage(package(counters));
    expect(serialized.accepted(), "synthetic package serializes");
    result.preview = ImmutableDiagnosticsPreview::fromSerialization(serialized, revision, fence, counters);
    expect(result.preview.has_value(), "synthetic validated preview accepted");
    return result;
}

DiagnosticUiSnapshot ticket(const Clock& clock, const DiagnosticUiFence fence = {1, 2, 3, 4},
    const std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::time_point{}, const bool historical = false)
{
    auto result = base(fence, State::Ticket);
    devour::client::DiagnosticsTicket value;
    value.ticket = "RB-0123456789AB";
    value.version = 1;
    value.audience = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    value.issuedAt = value.asOf = clock.wall - 2s;
    value.metadataExpiresAt = clock.wall + 1s;
    value.retentionExpiresAt = clock.wall + 1h;
    devour::client::DiagnosticsReceiptAcceptance acceptance;
    acceptance.ticket = value;
    expect(acceptance.accepted(), "synthetic typed acceptance");
    result.receipt = PreviouslyAcceptedDiagnosticsReceipt::fromAcceptance(acceptance, fence,
        deadline == std::chrono::steady_clock::time_point{} ? clock.steady + 1h : deadline, historical);
    expect(result.receipt.has_value(), "synthetic receipt redacted");
    return result;
}

struct Harness {
    Clock clock;
    DiagnosticUiFence current{1, 2, 3, 4};
    std::vector<DiagnosticUiCommand> commands;
    std::vector<QString> clipboard;
    bool accepted{true};
    bool copied{true};
    std::function<void(const DiagnosticUiCommand&)> onDispatch;
    std::unique_ptr<DiagnosticsController> controller;

    explicit Harness(const bool clipboardAvailable = true) {
        DiagnosticsControllerOptions options;
        options.wallNow = [this] { return clock.wall; };
        options.steadyNow = [this] { return clock.steady; };
        options.currentFence = [this] { return current; };
        options.dispatch = [this](const DiagnosticUiCommand& command) {
            commands.push_back(command);
            if (onDispatch) onDispatch(command);
            return accepted;
        };
        if (clipboardAvailable) options.copyTicket = [this](const QString& value) {
            clipboard.push_back(value); return copied;
        };
        controller = std::make_unique<DiagnosticsController>(std::move(options));
        publish(base(current));
    }
    void publish(DiagnosticUiSnapshot snapshot) {
        current = snapshot.fence;
        controller->setSnapshot(std::move(snapshot));
    }
};

void openingIsPresentationOnlyAndDefaultCommandsDeny()
{
    DiagnosticsController empty;
    empty.open(DiagnosticsController::Source::Connection);
    expect(!empty.canCheck() && !empty.canSend() && !empty.copyTicket(), "defaults deny all side effects");
    Harness h;
    h.publish(preview(h.current));
    h.controller->setConsent(true);
    h.controller->open(DiagnosticsController::Source::Notices);
    h.controller->open(DiagnosticsController::Source::ServerStatus);
    h.controller->open(DiagnosticsController::Source::Connection);
    expect(h.commands.empty() && h.clipboard.empty(), "opening any source runs no command/probe/POST/copy");
    expect(!h.controller->consent() && !h.controller->canSend(), "opening resets consent");
    h.controller->open(static_cast<DiagnosticsController::Source>(99));
    expect(h.commands.empty(), "unknown source ignored");
    expect(h.controller->preview().contains("\"consent\":true"), "would-send schema literal is not user consent");
}

void fourRowsHaveOnlyFixedTypedValues()
{
    Harness h;
    auto value = base(h.current, State::Results);
    value.model.stages[0] = {Stage::Dns, Progress::Complete, devour::client::DiagnosticCheck{Stage::Dns, Result::Ok, Error::None, 13}, Reason::None};
    value.model.stages[1] = {Stage::Entry, Progress::Complete, devour::client::DiagnosticCheck{Stage::Entry, Result::Failed, Error::EntryUnreachable, 21}, Reason::None};
    value.model.stages[2] = {Stage::Exit, Progress::Complete, devour::client::DiagnosticCheck{Stage::Exit, Result::Skipped, Error::None, 0}, Reason::UnprovenBinding};
    value.model.stages[3] = {Stage::Connectivity, Progress::Complete, devour::client::DiagnosticCheck{Stage::Connectivity, Result::Skipped, Error::None, 0}, Reason::InconclusiveProxy};
    h.publish(value);
    const auto rows = h.controller->stages();
    expect(rows.size() == 4 && rows[0].toMap().value("stage") == "dns" && rows[1].toMap().value("stage") == "entry" &&
        rows[2].toMap().value("stage") == "exit" && rows[3].toMap().value("stage") == "connectivity", "four stable ordered stages");
    expect(rows[0].toMap().value("result") == "ok" && rows[0].toMap().value("durationMs") == 13 &&
        rows[1].toMap().value("result") == "failed" && rows[2].toMap().value("reason") == "unproven_binding" &&
        rows[3].toMap().value("reason") == "inconclusive_proxy", "real typed verdicts and distinct proxy connectivity");
    for (const auto& row : rows) expect(row.toMap().size() == 4, "only stage result reason duration roles");
    value.model.stages[0].check->error = Error::DnsFailed;
    value.model.stages[1].check->durationMs = 300001;
    value.model.stages[2].progress = static_cast<Progress>(99);
    h.publish(value);
    const auto bad = h.controller->stages();
    for (int index = 0; index < 3; ++index) expect(bad[index].toMap().value("result") == "skipped" &&
        bad[index].toMap().value("reason") == "invalid_observation", "invalid measurements never false PASS");
}

void checksAndPreviewAreIndependentAndCoalesced()
{
    Harness h;
    expect(h.controller->canPreparePreview(), "Idle explicit preview independent of check");
    h.controller->preparePreview();
    h.controller->preparePreview();
    expect(h.commands.size() == 1 && std::holds_alternative<PrepareDiagnosticPreview>(h.commands[0]), "preview does not start a check and double click coalesces");
    h.publish(base(h.current));
    h.commands.clear();
    h.controller->startCheck();
    h.controller->startCheck();
    expect(h.commands.size() == 1 && std::holds_alternative<StartDiagnosticCheck>(h.commands[0]) && h.controller->checking(), "single explicit check");
    auto checking = base(h.current, State::Checking);
    checking.model.stages[0].progress = Progress::Running;
    h.publish(checking);
    expect(h.controller->runningStage() == "dns" && h.controller->stages()[0].toMap().value("result") == "running", "typed running stage");
    h.controller->preparePreview();
    expect(h.commands.size() == 1, "busy cannot build a second flow");
}

void exactPreviewAndRevisionBindExplicitConsent()
{
    Harness h;
    constexpr std::uint64_t revision = 9007199254740993ULL;
    auto value = preview(h.current, revision);
    const std::string body{value.preview->canonicalBody()};
    h.publish(value);
    expect(h.controller->preview().toUtf8().toStdString() == body && h.controller->previewRevision() == "9007199254740993", "exact bytes and decimal uint64 beyond QML integer precision");
    expect(!h.controller->send() && h.commands.empty(), "unchecked preview never sends");
    h.controller->setConsent(true);
    expect(h.controller->canSend() && h.controller->send(), "explicit checked same preview accepted");
    expect(!h.controller->send() && h.commands.size() == 1 && !h.controller->consent(), "repeated confirm only one command and consent consumed");
    const auto& command = std::get<ConfirmDiagnosticSubmission>(h.commands[0]);
    expect(command.previewRevision == revision && command.userConsented && command.expected == h.current, "closed typed confirm binds exact revision and fence without UI JSON/key");
    expect(h.controller->preview().toUtf8().toStdString() == body, "confirm cannot reassemble body");
}

void consentResetsForEveryChangedPacketOrFence()
{
    Harness h;
    auto value = preview(h.current);
    h.publish(value);
    h.controller->setConsent(true);
    h.controller->setIncludeCounters(true);
    expect(!h.controller->consent() && !h.controller->previewAvailable(), "counter selection invalidates old preview and consent");
    h.publish(preview(h.current, 2, true));
    h.controller->setConsent(true);
    h.publish(preview(h.current, 3, true));
    expect(!h.controller->consent(), "revision change clears consent");
    h.controller->setConsent(true);
    auto changed = package(true);
    changed.appVersion.patch = 48;
    value = preview(h.current, 3, true);
    value.preview = ImmutableDiagnosticsPreview::fromSerialization(devour::client::serializeDiagnosticsPackage(changed), 3, h.current, true);
    h.publish(value);
    expect(!h.controller->consent(), "same revision different body cannot inherit checkbox");
    h.controller->setConsent(true);
    ++h.current.deviceGeneration;
    ++h.current.accountGeneration;
    h.publish(preview(h.current, 4, true));
    expect(!h.controller->consent(), "same-account device scope change clears consent");
    h.controller->setConsent(true);
    h.controller->close();
    expect(!h.controller->consent(), "close clears checkbox without submit");
}

void staleCallbacksCannotEraseBusySuccessor()
{
    Harness h;
    const auto old = preview(h.current);
    auto successorFence = h.current;
    successorFence.accountGeneration += 2;
    successorFence.deviceGeneration += 1;
    successorFence.routeGeneration += 1;
    successorFence.operationGeneration += 1;
    h.publish(preview(successorFence, 2));
    h.controller->setConsent(true);
    expect(h.controller->send() && h.controller->sending(), "successor command busy");
    h.controller->setSnapshot(old);
    auto oldDevice = preview(successorFence, 3);
    --oldDevice.fence.deviceGeneration;
    h.controller->setSnapshot(oldDevice);
    auto oldRoute = preview(successorFence, 3);
    --oldRoute.fence.routeGeneration;
    h.controller->setSnapshot(oldRoute);
    auto oldOperation = preview(successorFence, 3);
    --oldOperation.fence.operationGeneration;
    h.controller->setSnapshot(oldOperation);
    expect(h.controller->sending() && h.controller->previewRevision() == "2" && h.commands.size() == 1,
        "old account device route operation snapshots cannot clear successor busy/data");
    expect(!h.controller->send(), "late callbacks cannot permit duplicate successor submit");
}

void gettersAndClicksFenceWithoutAnyCallback()
{
    Harness h;
    h.publish(preview(h.current));
    h.controller->setConsent(true);
    ++h.current.deviceGeneration;
    expect(!h.controller->previewAvailable() && !h.controller->consent() && !h.controller->send() &&
        h.commands.empty() && h.controller->preview().isEmpty(), "getters/click reject changed device before signal delivery");
    h.publish(preview(h.current, 2));
    h.controller->setConsent(true);
    ++h.current.routeGeneration;
    expect(!h.controller->send() && h.commands.empty(), "route change rejects click immediately");
    h.publish(preview(h.current, 3));
    ++h.current.operationGeneration;
    expect(!h.controller->canCheck() && !h.controller->canPreparePreview(), "operation change rejects new work before delivery");
}

void cancellingCheckKeepsOnlyMeasuredPartialResults()
{
    Harness h;
    auto value = base(h.current, State::Checking);
    value.model.stages[0] = {Stage::Dns, Progress::Complete, devour::client::DiagnosticCheck{Stage::Dns, Result::Ok, Error::None, 9}, Reason::None};
    value.model.stages[1].progress = Progress::Running;
    h.publish(value);
    h.controller->cancel();
    expect(h.commands.size() == 1 && std::holds_alternative<CancelDiagnosticUiOperation>(h.commands[0]) && !h.controller->busy(), "cancel UI immediately and signal root");
    const auto rows = h.controller->stages();
    expect(rows[0].toMap().value("result") == "ok" && rows[0].toMap().value("durationMs") == 9 &&
        rows[1].toMap().value("result") == "skipped" && rows[1].toMap().value("reason") == "cancelled", "retain completed evidence; unmeasured stages cancelled/skipped");
    h.controller->setSnapshot(ticket(h.clock, h.current));
    expect(h.controller->ticket().isEmpty() && !h.controller->canCopyTicket(), "samefence late success after cancel cannot revive ticket");
    ++h.current.operationGeneration;
    value = base(h.current, State::Cancelled);
    h.publish(value);
    expect(h.controller->state() == "cancelled" && h.controller->canCheck(), "root advanced cancellation permits next explicit check");
}

void ambiguousCancelRetainsExactPendingAndExplicitRetry()
{
    Harness h;
    auto value = preview(h.current, 8, false, State::Sending);
    value.unresolvedPending = value.model.pendingOperation = true;
    const std::string body{value.preview->canonicalBody()};
    h.publish(value);
    h.controller->close();
    expect(h.controller->pending() && h.controller->state() == "receipt_unconfirmed" && h.commands.size() == 1,
        "cancel POST retains potentially delivered operation; no deletion or new packet");
    ++h.current.operationGeneration;
    value = preview(h.current, 8, false, State::ReceiptUnconfirmed);
    value.unresolvedPending = value.model.pendingOperation = true;
    value.error = DiagnosticUiError::TransportFailure;
    h.publish(value);
    expect(!h.controller->canCheck() && !h.controller->canPreparePreview() && !h.controller->retry(), "pending gates new package; retry requires consent");
    h.controller->setIncludeCounters(true);
    expect(!h.controller->includeCounters() && h.controller->preview().toUtf8().toStdString() == body, "pending body/counters cannot mutate");
    h.controller->setConsent(true);
    expect(h.controller->retry() && !h.controller->retry() && h.commands.size() == 2, "one explicit same-pending retry");
    const auto& retry = std::get<RetryDiagnosticSubmission>(h.commands[1]);
    expect(retry.expected == h.current && retry.previewRevision == 8 && retry.userConsented &&
        h.controller->preview().toUtf8().toStdString() == body, "retry passes exact saved revision; key/body stay runtime owned");
}

void restoringPendingDoesNotAutosendAndDiscardNeedsAcknowledgment()
{
    Harness h;
    auto value = preview(h.current, 6);
    value.unresolvedPending = value.model.pendingOperation = true;
    h.publish(value);
    h.controller->open(DiagnosticsController::Source::Connection);
    expect(h.commands.empty() && !h.controller->consent() && !h.controller->canSend() && !h.controller->retry(), "saved pending only previews, no autosend");
    expect(!h.controller->discardPending(false) && h.commands.empty(), "ambiguous-delivery discard needs explicit acknowledgment");
    expect(h.controller->discardPending(true) && h.commands.size() == 1, "acknowledged local discard command");
    const auto& discard = std::get<DiscardPendingDiagnostics>(h.commands[0]);
    expect(discard.acknowledgedPossibleDelivery && discard.previewRevision == 6, "discard exact operation and warning acknowledgment");
}

void retryBackoffIsAbsoluteAndConflictIsHard()
{
    Harness h;
    auto value = preview(h.current, 9, false, State::ReceiptUnconfirmed);
    value.unresolvedPending = value.model.pendingOperation = true;
    value.error = DiagnosticUiError::RequestInProgress;
    value.retryNotBefore = h.clock.steady + 30s;
    h.publish(value);
    h.controller->setConsent(true);
    h.clock.wall += 365 * 24h;
    expect(!h.controller->retry() && h.commands.empty(), "wall jump cannot shorten retry lease");
    h.clock.wall -= 2 * 365 * 24h;
    h.clock.steady += 30s;
    h.controller->reevaluate();
    expect(h.controller->canRetry(), "captured monotonic backoff elapsed permits explicit retry");
    value.retryNotBefore.reset();
    value.error = DiagnosticUiError::IdempotencyConflict;
    h.publish(value);
    h.controller->setConsent(true);
    expect(!h.controller->retry() && h.commands.empty(), "conflict cannot mint fresh operation/key implicitly");
}

void expiredFirstReceiptNeverEnablesTicketOrCopy()
{
    Harness h;
    auto value = preview(h.current, 7, false, State::ReceiptUnconfirmed);
    value.unresolvedPending = value.model.pendingOperation = true;
    value.error = DiagnosticUiError::ReceiptExpired;
    h.publish(value);
    expect(h.controller->error() == "receipt_expired" && h.controller->pending() &&
        h.controller->ticket().isEmpty() && !h.controller->copyTicket() && h.clipboard.empty(), "late expired first receipt stays unconfirmed without raw ticket");
    value.error = DiagnosticUiError::VerificationFailed;
    h.publish(value);
    expect(h.controller->ticket().isEmpty() && !h.controller->canCopyTicket(), "unverified HTTP201 has no copyable code");
}

void acceptedHistoricalReceiptCopiesOnlyExplicitValidatedCode()
{
    Harness h;
    h.publish(ticket(h.clock, h.current, h.clock.steady + 1h, true));
    h.clock.wall += 10s;
    h.clock.steady += 10s;
    h.controller->open(DiagnosticsController::Source::Notices);
    expect(h.clipboard.empty() && h.controller->receiptHistorical() && h.controller->retentionUntil().isValid(), "historical retention distinct from short outerTTL; open never copies");
    expect(h.controller->copyTicket() && h.clipboard.size() == 1 && h.clipboard[0] == "RB-0123456789AB", "only explicit validated ticket enters injected clipboard");
    const auto roles = h.controller->stages();
    const auto json = QJsonDocument::fromVariant(roles).toJson();
    expect(!json.contains("audience") && !json.contains("idempotency") && !json.contains("request_sha256"), "no receipt/auth binding roles in UI");
    ++h.current.deviceGeneration;
    expect(h.controller->ticket().isEmpty() && !h.controller->copyTicket() && h.clipboard.size() == 1, "device changed before callback hides former ticket immediately");
}

void retentionWallAndSteadyLeasesNeverReanchor()
{
    Harness h;
    const auto value = ticket(h.clock, h.current, h.clock.steady + 10s);
    h.publish(value);
    h.clock.steady += 11s;
    h.clock.wall -= 24h;
    expect(!h.controller->copyTicket() && h.controller->receiptHistorical(), "monotonic retention expires even when wall rolls back");
    h.publish(value);
    expect(!h.controller->canCopyTicket(), "same delivery does not renew deadline");
    const auto reanchored = ticket(Clock{}, h.current, h.clock.steady + 1h);
    h.publish(reanchored);
    expect(!h.controller->copyTicket() && h.clipboard.empty(), "same ticket/retention clamps to earliest captured deadline");
    Harness wallOnly;
    wallOnly.publish(ticket(wallOnly.clock, wallOnly.current));
    wallOnly.clock.wall += 2h;
    expect(!wallOnly.controller->copyTicket(), "wall expiry also denies even when steady lease not elapsed");
}

void defaultThrowingAndMissingDeadlineClipboardDeny()
{
    Harness absent(false);
    absent.publish(ticket(absent.clock, absent.current));
    expect(!absent.controller->canCopyTicket() && !absent.controller->copyTicket() && absent.clipboard.empty(), "no OS clipboard fallback");
    Harness failed;
    failed.copied = false;
    failed.publish(ticket(failed.clock, failed.current));
    expect(!failed.controller->copyTicket() && failed.controller->error() == "clipboard_unavailable", "sink failure fixed local error");
    Clock clock;
    DiagnosticsControllerOptions options;
    options.wallNow = [&] { return clock.wall; };
    options.steadyNow = [&] { return clock.steady; };
    options.copyTicket = [](const QString&) -> bool { throw std::runtime_error("PRIVATE_MACHINE_SENTINEL"); };
    DiagnosticsController throwing(options);
    throwing.setSnapshot(ticket(clock));
    expect(!throwing.copyTicket() && throwing.error() == "clipboard_unavailable" && !throwing.error().contains("PRIVATE"), "exceptions never echoed");
    auto invalid = ticket(clock);
    invalid.receipt = ticket(clock, {7, 8, 9, 10}).receipt;
    throwing.setSnapshot(invalid);
    expect(throwing.ticket().isEmpty() && !throwing.copyTicket(), "receipt fence mismatch denies copy");
    throwing.setSnapshot(ticket(clock, {1, 2, 3, 4}, clock.steady - 1ms));
    expect(!throwing.copyTicket(), "already elapsed absolute retention denies even fresh wall");
}

void maliciousPreviewAndUnknownEnumsNeverReachUi()
{
    Harness h;
    auto value = preview(h.current);
    const devour::client::DiagnosticsPackageSerialization unsafe{
        std::string{"{\"schema\":1,\"consent\":true,\"hostname\":\"PRIVATE_MACHINE_SENTINEL\",\"ip\":\"192.0.2.42\"}"},
        devour::client::DiagnosticsPackageError::None};
    value.preview = ImmutableDiagnosticsPreview::fromSerialization(unsafe, 1, h.current, false);
    expect(!value.preview, "immutable adapter refuses arbitrary fields rather than scrub");
    h.publish(value);
    h.controller->setConsent(true);
    expect(h.controller->preview().isEmpty() && !h.controller->send() && h.commands.empty(), "invalid package text never visible or sendable");
    value.model.state = static_cast<State>(99);
    value.error = static_cast<DiagnosticUiError>(99);
    h.publish(value);
    expect(!h.controller->canCheck() && !h.controller->canSend() && !h.controller->error().contains("PRIVATE"), "unknown enum cannot authorize action or expose arbitrary text");
}

void commandFailureReentrancyAndLifetimeAreSafe()
{
    Harness h;
    h.accepted = false;
    h.controller->startCheck();
    expect(!h.controller->busy() && h.controller->error() == "capability_unavailable", "refused command no fabricated result");
    h.accepted = true;
    h.onDispatch = [&](const auto&) { h.controller->startCheck(); };
    h.controller->startCheck();
    expect(h.commands.size() == 2, "reentrant callback cannot dispatch duplicate command");
    DiagnosticUiFence current{1, 2, 3, 4};
    std::unique_ptr<DiagnosticsController> owned;
    DiagnosticsControllerOptions options;
    options.currentFence = [&] { return current; };
    options.dispatch = [&](const auto&) { owned.reset(); return true; };
    owned = std::make_unique<DiagnosticsController>(options);
    owned->setSnapshot(base(current));
    owned->startCheck();
    expect(!owned, "callback may destroy controller without late member access");
}

void explicitClockChangeAndTimerRefreshOnlyUi()
{
    Harness h;
    int changed = 0;
    QObject::connect(h.controller.get(), &DiagnosticsController::changed, [&] { ++changed; });
    h.publish(ticket(h.clock, h.current, h.clock.steady + 10ms));
    h.clock.steady += 11ms;
    h.controller->reevaluate();
    expect(changed >= 2 && !h.controller->canCopyTicket() && h.commands.empty() && h.clipboard.empty(), "fake clock refreshes bindings with zero network/copy actions");
    Clock clock;
    DiagnosticsControllerOptions options;
    options.wallNow = [&] { return clock.wall; };
    options.copyTicket = [](const QString&) { return true; };
    DiagnosticsController timed(options);
    auto value = ticket(clock, {1, 2, 3, 4}, std::chrono::steady_clock::now() + 10ms);
    timed.setSnapshot(value);
    int expiredChanges = 0;
    QObject::connect(&timed, &DiagnosticsController::changed, [&] { if (!timed.canCopyTicket()) ++expiredChanges; });
    QEventLoop eventLoop;
    QTimer::singleShot(50, &eventLoop, &QEventLoop::quit);
    eventLoop.exec();
    expect(expiredChanges >= 1 && !timed.canCopyTicket(), "captured absolute retention timer emits expiry without reanchor");
}

void extremeClocksSaturateTimersAndClockFaultsDeny()
{
    Harness h;
    auto value = ticket(h.clock, h.current);
    h.clock.wall = std::chrono::system_clock::time_point::min();
    h.clock.steady = std::chrono::steady_clock::time_point::min();
    h.publish(value);
    expect(h.controller->canCopyTicket(), "extreme past clocks safely saturate timer without native signed subtraction");
    h.clock.wall = std::chrono::system_clock::time_point::max();
    h.clock.steady = std::chrono::steady_clock::time_point::max();
    h.controller->reevaluate();
    expect(!h.controller->copyTicket(), "extreme future has no retained authority");
    DiagnosticsControllerOptions options;
    options.wallNow = []() -> std::chrono::system_clock::time_point { throw std::runtime_error("PRIVATE"); };
    options.steadyNow = []() -> std::chrono::steady_clock::time_point { throw std::runtime_error("PRIVATE"); };
    options.copyTicket = [](const QString&) { return true; };
    DiagnosticsController fault(options);
    fault.setSnapshot(value);
    expect(!fault.copyTicket(), "clock exceptions fail closed");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"opening zero effects and defaults deny", openingIsPresentationOnlyAndDefaultCommandsDeny},
        {"four typed bounded rows", fourRowsHaveOnlyFixedTypedValues},
        {"independent preview and coalesced check", checksAndPreviewAreIndependentAndCoalesced},
        {"exact bytes revision and explicit consent", exactPreviewAndRevisionBindExplicitConsent},
        {"changed body revision counters fence close reset consent", consentResetsForEveryChangedPacketOrFence},
        {"stale callbacks retain successor busy", staleCallbacksCannotEraseBusySuccessor},
        {"checked getters fence before signal", gettersAndClicksFenceWithoutAnyCallback},
        {"cancel checking measured partial only", cancellingCheckKeepsOnlyMeasuredPartialResults},
        {"cancel POST pending same packet explicit retry", ambiguousCancelRetainsExactPendingAndExplicitRetry},
        {"restored pending no autosend acknowledged discard", restoringPendingDoesNotAutosendAndDiscardNeedsAcknowledgment},
        {"absolute retry backoff and hard conflict", retryBackoffIsAbsoluteAndConflictIsHard},
        {"expired first receipt unconfirmed no code", expiredFirstReceiptNeverEnablesTicketOrCopy},
        {"historical accepted ticket explicit clipboard", acceptedHistoricalReceiptCopiesOnlyExplicitValidatedCode},
        {"wall steady retention no reanchor", retentionWallAndSteadyLeasesNeverReanchor},
        {"clipboard default fault and receipt fence", defaultThrowingAndMissingDeadlineClipboardDeny},
        {"arbitrary JSON and unknown enums deny", maliciousPreviewAndUnknownEnumsNeverReachUi},
        {"command failure reentrancy destruction", commandFailureReentrancyAndLifetimeAreSafe},
        {"explicit clock and expiry timer no sends", explicitClockChangeAndTimerRefreshOnlyUi},
        {"extreme clocks bounded timers", extremeClocksSaturateTimersAndClockFaultsDeny},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
