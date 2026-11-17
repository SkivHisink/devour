#include "diagnostics/ConnectionDiagnosticModel.h"

#include <nlohmann/json.hpp>

#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::client;
using namespace devour::diagnostics;
using namespace std::chrono_literals;
using Time = std::chrono::steady_clock::time_point;
using State = ConnectionDiagnosticState;
using Reason = LocalDiagnosticReason;
using Json = nlohmann::json;
void expect(const bool value, const std::string& message)
{ if (!value) throw std::runtime_error(message); }
Time start() { return Time(std::chrono::duration_cast<Time::duration>(100s)); }
DiagnosticSessionContext context()
{ return {11U, 22U, true, LocalDiagnosticProtocol::WireGuard}; }
DiagnosticsIdempotencyKey key(const std::string_view text = "diagnostic-model-fixture-0001")
{
    const auto parsed = DiagnosticsIdempotencyKey::parse(text);
    expect(parsed.has_value(), "synthetic key invalid");
    return *parsed;
}
DiagnosticEvidence evidence(const DiagnosticStage stage)
{
    switch (stage) {
    case DiagnosticStage::Dns: return DiagnosticEvidence::BoundDns;
    case DiagnosticStage::Entry: return DiagnosticEvidence::AuthenticatedEngineHandshakePeerRx;
    case DiagnosticStage::Exit: return DiagnosticEvidence::BoundEgress;
    case DiagnosticStage::Connectivity: return DiagnosticEvidence::BoundHttps204;
    case DiagnosticStage::Api: return DiagnosticEvidence::FreshAuthenticatedApi;
    }
    throw std::runtime_error("invalid test stage");
}
DiagnosticProbeObservation positive(const DiagnosticProbeRequest& request, const Time completed)
{
    return {request.generation, request.stage, DiagnosticResult::Ok, DiagnosticError::None,
        evidence(request.stage), Reason::None, request.startedAt, completed, true};
}
void finishCheck(ConnectionDiagnosticModel& model, const DiagnosticSessionContext& scope, const Time began = start())
{
    expect(model.beginCheck(scope, began), "could not start test check");
    auto now = began;
    for (unsigned i = 0; i < 4U; ++i) {
        const auto request = model.beginNextStage(scope, now);
        expect(request.has_value(), "ordered stage unavailable");
        now += std::chrono::milliseconds(10U + i);
        expect(model.observe(positive(*request, now), scope, now), "genuine stage observation rejected");
    }
    expect(model.snapshot().state == State::Results, "four completed stages did not produce Results");
}
void preview(ConnectionDiagnosticModel& model, const DiagnosticSessionContext& scope)
{
    model.contextChanged(scope, start());
    const auto result = model.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, std::nullopt);
    expect(result.accepted(), "explicit no-native preview unavailable");
}
PreparedDiagnosticsRequest beginSending(ConnectionDiagnosticModel& model, const DiagnosticSessionContext& scope,
    const DiagnosticsIdempotencyKey& id = key())
{
    expect(model.setConsent(true, model.snapshot().previewRevision), "explicit consent unavailable");
    const auto result = model.beginSubmission(id, scope);
    expect(result.accepted(), "consented preparation failed");
    return *result.request;
}
void durablePost(ConnectionDiagnosticModel& model, const DiagnosticSessionContext& scope)
{
    const auto generation = model.snapshot().generation;
    expect(model.pendingPersisted(generation, true), "durable pending gate failed");
    expect(model.beginPostAttempt(generation, scope).has_value(), "durable explicit POST unavailable");
}
DiagnosticsReceiptAcceptance acceptedReceipt(const PreparedDiagnosticsRequest& request)
{
    // Model injects the result of the separately tested cryptographic service.
    // This stub does not exercise receipt signature acceptance.
    DiagnosticsTicket ticket;
    ticket.ticket = "RB-SYNTHETICMODEL1"; ticket.version = 1U;
    ticket.requestDigest = request.requestDigest();
    return {.ticket = std::move(ticket)};
}
void noAutomaticWorkAndExplicitIdlePreview()
{
    ConnectionDiagnosticModel model;
    expect(model.snapshot().state == State::Idle && !model.snapshot().consentChecked && !model.snapshot().pendingOperation &&
        !model.runDeadline() && !model.beginNextStage(context(), start()), "construction started work");
    preview(model, context());
    const auto result = model.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, std::nullopt);
    const auto body = Json::parse(*result.canonicalBody);
    expect(body["checks"].empty() && !body.contains("counters") && model.snapshot().state == State::Preview &&
        !model.snapshot().consentChecked && !model.runDeadline(), "Idle preview invented native work");
    expect(model.beginSubmission(key(), context()).error == DiagnosticsPackageError::MissingConsent,
        "preview consent:true serialized data itself authorized upload");
    expect(!model.beginPostAttempt(model.snapshot().generation, context()), "preview automatically sent data");
}
void exactStageOrderEvidenceAndMeasuredDuration()
{
    ConnectionDiagnosticModel model; const auto scope = context();
    expect(model.beginCheck(scope, start()), "check failed");
    const auto request = model.beginNextStage(scope, start());
    expect(request && request->stage == DiagnosticStage::Dns && request->deadline == start() + 3s, "first stage/deadline wrong");
    auto result = positive(*request, start() + 1500us);
    result.evidence = DiagnosticEvidence::None;
    expect(!model.observe(result, scope, result.completedAt), "unproven DNS became PASS");
    result.evidence = DiagnosticEvidence::BoundEgress;
    expect(!model.observe(result, scope, result.completedAt), "wrong proof became DNS PASS");
    result = positive(*request, start() + 1500us);
    result.actuallyStarted = false;
    expect(!model.observe(result, scope, result.completedAt), "unstarted stage became PASS");
    result = positive(*request, start() + 1500us);
    result.stage = DiagnosticStage::Entry;
    expect(!model.observe(result, scope, result.completedAt), "out-of-order stage accepted");
    result = positive(*request, start() + 1500us);
    expect(model.observe(result, scope, result.completedAt), "proven DNS rejected");
    expect(model.snapshot().stages[0].check->durationMs == 1U, "measured fractional milliseconds were invented/rounded upward");
    const auto entry = model.beginNextStage(scope, result.completedAt);
    expect(entry && entry->stage == DiagnosticStage::Entry, "entry did not follow DNS");
    auto weak = positive(*entry, entry->startedAt + 5ms); weak.evidence = DiagnosticEvidence::BoundHttps204;
    expect(!model.observe(weak, scope, weak.completedAt), "HTTPS test replaced engine handshake peer RX readiness");
    weak = positive(*entry, entry->startedAt + 5ms);
    expect(model.observe(weak, scope, weak.completedAt), "authenticated engine evidence rejected");
}
void orderedRetrospectiveNativeTimesDoNotReanchor()
{
    ConnectionDiagnosticModel model; const auto scope = context();
    expect(model.beginCheck(scope, start()), "check failed");
    const auto fence = model.snapshot().generation;
    constexpr std::array stages{DiagnosticStage::Dns, DiagnosticStage::Entry, DiagnosticStage::Exit, DiagnosticStage::Connectivity};
    constexpr std::array<std::chrono::milliseconds, 4> duration{20ms, 40ms, 3000ms, 0ms};
    auto nativeStart = start();
    for (std::size_t i = 0; i < stages.size(); ++i) {
        const DiagnosticProbeRequest request{fence, stages[i], nativeStart, nativeStart + 3s};
        auto observation = positive(request, nativeStart + duration[i]);
        if (i == 2U) {
            observation.result = DiagnosticResult::Timeout; observation.error = DiagnosticError::Timeout;
            observation.evidence = DiagnosticEvidence::None;
        } else if (i == 3U) {
            observation.result = DiagnosticResult::Skipped; observation.error = DiagnosticError::None;
            observation.evidence = DiagnosticEvidence::None; observation.actuallyStarted = false;
            observation.reason = Reason::PartialFaultDomain;
        }
        expect(model.observeRetrospective(observation, scope, start() + 8s), "native captured stage rejected at polling time");
        expect(model.snapshot().stages[i].check->durationMs == static_cast<unsigned>(duration[i].count()), "poll time replaced measured duration");
        nativeStart = observation.completedAt;
    }
    expect(model.runDeadline() == start() + 15s && model.snapshot().state == State::Results, "polling reanchored original run budget");
    expect(!model.observeRetrospective({fence, DiagnosticStage::Dns}, scope, start() + 8s), "finished native stage replay accepted");
}
void originalBudgetAndStageDeadlines()
{
    ConnectionDiagnosticModel model; const auto scope = context();
    expect(!model.beginCheck(scope, start(), {15001ms, 3s}) && !model.beginCheck(scope, start(), {15s, 3001ms}) &&
        !model.beginCheck(scope, Time::max() - 1ms), "invalid/wrapping budgets accepted");
    expect(model.beginCheck(scope, start()), "check failed");
    const auto request = model.beginNextStage(scope, start() + 14s);
    expect(request && request->deadline == start() + 15s, "last stage exceeded shared 15s deadline");
    auto tooLate = positive(*request, start() + 15s + 1ms);
    expect(!model.observe(tooLate, scope, tooLate.completedAt), "late PASS escaped shared deadline");
    auto timeout = positive(*request, start() + 14999ms); timeout.result = DiagnosticResult::Timeout;
    timeout.error = DiagnosticError::Timeout; timeout.evidence = DiagnosticEvidence::None;
    expect(!model.observe(timeout, scope, timeout.completedAt), "timeout invented before actual deadline");
    const auto old = model.snapshot().generation;
    expect(model.budgetExpired(start() + 15s) == old && model.snapshot().state == State::Cancelled &&
        model.snapshot().reason == Reason::BudgetExhausted, "original budget did not cancel checking");
    expect(!model.observe(positive(*request, start() + 15s), scope, start() + 15s), "expired operation published late result");
    expect(model.snapshot().stages[0].check->result == DiagnosticResult::Skipped &&
        model.snapshot().stages[0].check->durationMs == 0U, "cancel invented a native duration/failure");
}
void temporalFenceOverlapFutureAndGeneration()
{
    ConnectionDiagnosticModel model; const auto scope = context(); expect(model.beginCheck(scope, start()), "check failed");
    DiagnosticProbeRequest request{model.snapshot().generation, DiagnosticStage::Dns, start(), start() + 3s};
    auto value = positive(request, start() + 10ms);
    ++value.generation.operation;
    expect(!model.observeRetrospective(value, scope, start() + 20ms), "foreign operation generation accepted");
    value = positive(request, start() + 10ms); value.startedAt = start() - 1ms;
    expect(!model.observeRetrospective(value, scope, start() + 20ms), "pre-run time accepted");
    value = positive(request, start() + 30ms);
    expect(!model.observeRetrospective(value, scope, start() + 20ms), "future completion accepted");
    value = positive(request, start() + 10ms);
    expect(model.observeRetrospective(value, scope, start() + 20ms), "valid retrospective rejected");
    request.stage = DiagnosticStage::Entry; request.startedAt = start() + 9ms;
    expect(!model.observeRetrospective(positive(request, start() + 15ms), scope, start() + 20ms), "overlapping native stages accepted");
    request.startedAt = start() + 10ms;
    auto other = scope; ++other.routeGeneration;
    expect(!model.observeRetrospective(positive(request, start() + 15ms), other, start() + 20ms), "wrong route published native stage");
}
void skipAndFailureRemainExplicitWithoutSyntheticPass()
{
    ConnectionDiagnosticModel model; const auto scope = context(); expect(model.beginCheck(scope, start()), "check failed");
    auto request = model.beginNextStage(scope, start());
    DiagnosticProbeObservation skipped{request->generation, request->stage, DiagnosticResult::Skipped, DiagnosticError::None,
        DiagnosticEvidence::None, Reason::UnprovenBinding, start(), start(), false};
    expect(model.observe(skipped, scope, start()), "unavailable stage could not be skipped");
    request = model.beginNextStage(scope, start());
    auto failed = positive(*request, start() + 5ms); failed.result = DiagnosticResult::Failed;
    failed.error = DiagnosticError::EntryUnreachable; failed.evidence = DiagnosticEvidence::None;
    expect(model.observe(failed, scope, failed.completedAt), "real negative engine observation rejected");
    request = model.beginNextStage(scope, failed.completedAt);
    auto partial = positive(*request, failed.completedAt + 20ms); partial.result = DiagnosticResult::Skipped;
    partial.error = DiagnosticError::None; partial.evidence = DiagnosticEvidence::None; partial.reason = Reason::InconclusiveProxy;
    expect(model.observe(partial, scope, partial.completedAt), "inconclusive proxy evidence misrepresented");
    request = model.beginNextStage(scope, partial.completedAt);
    expect(model.observe(positive(*request, partial.completedAt + 5ms), scope, partial.completedAt + 5ms), "later independent stage blocked by earlier negative");
    expect(model.snapshot().state == State::Results && model.snapshot().stages[0].check->result == DiagnosticResult::Skipped &&
        model.snapshot().stages[1].check->result == DiagnosticResult::Failed && model.snapshot().stages[2].reason == Reason::InconclusiveProxy,
        "local limitations became fabricated network failures/PASS");
}
void cancellationKeepsCompletedEvidenceAndFencesLate()
{
    ConnectionDiagnosticModel model; const auto scope = context(); expect(model.beginCheck(scope, start()), "check failed");
    const auto dns = model.beginNextStage(scope, start());
    expect(model.observe(positive(*dns, start() + 20ms), scope, start() + 20ms), "DNS failed");
    const auto entry = model.beginNextStage(scope, start() + 20ms);
    const auto old = model.snapshot().generation;
    expect(model.cancelCheck(Reason::Cancelled, start() + 25ms) == old && model.snapshot().generation != old, "cancel did not invalidate operation fence");
    expect(!model.observe(positive(*entry, start() + 40ms), scope, start() + 40ms), "cancelled operation published late entry");
    expect(model.snapshot().stages[0].check->durationMs == 20U && model.snapshot().stages[1].check->durationMs == 0U &&
        model.snapshot().stages[1].reason == Reason::Cancelled, "cancel altered completed evidence or invented active-stage elapsed time");
    expect(model.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, std::nullopt).accepted(), "honest cancelled partial report unavailable");
}
void previewRevisionConsentAndNoAccount()
{
    ConnectionDiagnosticModel model; const auto scope = context(); finishCheck(model, scope);
    expect(model.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, std::nullopt).accepted(), "preview failed");
    const auto first = model.snapshot().previewRevision;
    expect(model.setConsent(true, first), "consent failed");
    expect(model.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, DiagnosticCounters{400U,600U,2U}).accepted(), "selected counters preview failed");
    expect(model.snapshot().previewRevision > first && !model.snapshot().consentChecked && !model.setConsent(true, first) &&
        model.beginSubmission(key(), scope).error == DiagnosticsPackageError::MissingConsent, "stale preview checkbox authorized changed report");
    expect(model.setConsent(true, model.snapshot().previewRevision) && model.setConsent(false, model.snapshot().previewRevision) &&
        !model.snapshot().consentChecked, "unchecked consent retained authority");
    auto anonymous = scope; anonymous.enrolledAccountAvailable = false;
    ConnectionDiagnosticModel local; preview(local, anonymous);
    expect(local.setConsent(true, local.snapshot().previewRevision) && !local.beginSubmission(key(), anonymous).accepted(), "unenrolled account uploaded diagnostics");
}
void durablePendingMustPrecedeSinglePost()
{
    const auto scope = context(); ConnectionDiagnosticModel model; preview(model, scope);
    const auto request = beginSending(model, scope); const auto fence = model.snapshot().generation;
    expect(model.snapshot().pendingOperation && !model.beginPostAttempt(fence, scope), "POST preceded durable pending write");
    auto stale = fence; ++stale.operation;
    expect(!model.pendingPersisted(stale, true), "foreign durable-write completion admitted");
    expect(model.pendingPersisted(fence, true), "durable gate failed");
    const auto outbound = model.beginPostAttempt(fence, scope);
    expect(outbound && outbound->canonicalBody() == request.canonicalBody() && outbound->requestDigest() == request.requestDigest() &&
        !model.beginPostAttempt(fence, scope), "POST binding altered or duplicate attempt admitted");
    expect(!model.pendingPersisted(fence, true), "pending-write completion altered already posted operation");
    ConnectionDiagnosticModel failure; preview(failure, scope); static_cast<void>(beginSending(failure, scope));
    const auto failedFence = failure.snapshot().generation;
    expect(failure.pendingPersisted(failedFence, false) && failure.snapshot().state == State::SendFailed &&
        failure.snapshot().reason == Reason::PendingStoreFailure && !failure.beginPostAttempt(failedFence, scope), "failed journal write still sent");
}
void expiredReceiptRetainsExactBodyKeyForExplicitRetry()
{
    const auto scope = context(); ConnectionDiagnosticModel model; preview(model, scope);
    const auto request = beginSending(model, scope); durablePost(model, scope);
    const auto old = model.snapshot().generation;
    const DiagnosticsReceiptAcceptance expired{.error = DiagnosticsReceiptError::ReceiptExpired, .trustError = SignedPolicyError::Expired};
    expect(model.finishSubmission(old, expired, true) && model.snapshot().state == State::ReceiptUnconfirmed &&
        model.snapshot().pendingOperation && !model.snapshot().consentChecked, "TTL60 replay created confirmed ticket or dropped pending");
    expect(!model.beginCheck(scope, start() + 20s), "new operation replaced unresolved receipt");
    expect(model.restorePending(request, scope) && model.snapshot().state == State::Preview && !model.snapshot().consentChecked,
        "protected pending restoration auto-consented/sent");
    expect(!model.beginSubmission(request.idempotencyKey(), scope).accepted(), "restored pending retry did not require explicit consent");
    expect(model.setConsent(true, model.snapshot().previewRevision), "retry consent failed");
    expect(model.beginSubmission(key("diagnostic-model-fixture-0002"), scope).error == DiagnosticsPackageError::PendingOperation,
        "retry minted another key for unresolved package");
    const auto retry = model.beginSubmission(request.idempotencyKey(), scope);
    expect(retry.accepted() && retry.request->requestDigest() == request.requestDigest() &&
        retry.request->canonicalBody() == request.canonicalBody() && model.snapshot().generation != old, "explicit retry changed body/key/fence");
    expect(model.beginPostAttempt(model.snapshot().generation, scope).has_value(), "restored durable journal gate was lost");
}
void sendCancelDropsLateReceiptAndRetainsPending()
{
    const auto scope = context(); ConnectionDiagnosticModel model; preview(model, scope);
    const auto request = beginSending(model, scope); durablePost(model, scope);
    const auto old = model.snapshot().generation;
    expect(model.cancelSubmission(false, start()) == old && model.snapshot().state == State::ReceiptUnconfirmed &&
        model.snapshot().generation != old && model.snapshot().pendingOperation && !model.snapshot().consentChecked,
        "in-flight cancel erased uncertain delivery or kept authority");
    expect(!model.finishSubmission(old, acceptedReceipt(request), true), "cancelled raw receipt entered Ticket");
    expect(model.restorePending(request, scope), "cancelled pending cannot be explicitly resumed");
    static_cast<void>(beginSending(model, scope, request.idempotencyKey()));
    expect(model.cancelSubmission(false, start()).has_value() && model.snapshot().state == State::SendFailed,
        "pre-POST cancellation falsely asserted delivery");
}
void accountDeviceAndRouteChangesFenceAuthority()
{
    const auto scope = context(); ConnectionDiagnosticModel model; preview(model, scope);
    const auto request = beginSending(model, scope); durablePost(model, scope);
    const auto old = model.snapshot().generation;
    auto replacementDevice = scope; ++replacementDevice.accountGeneration; // same account, new credential audience
    model.contextChanged(replacementDevice, start());
    expect(model.snapshot().state == State::Idle && !model.snapshot().pendingOperation && !model.snapshot().consentChecked &&
        model.snapshot().generation.account == replacementDevice.accountGeneration && !model.finishSubmission(old, acceptedReceipt(request), true),
        "same-account device replacement retained old submission authority");
    // Runtime retains the durable old-scope journal; model never rebinds it.
    ConnectionDiagnosticModel route; preview(route, scope); const auto routeRequest = beginSending(route, scope); durablePost(route, scope);
    auto changedRoute = scope; ++changedRoute.routeGeneration; const auto routeOld = route.snapshot().generation;
    route.contextChanged(changedRoute, start());
    expect(route.snapshot().state == State::ReceiptUnconfirmed && route.snapshot().pendingOperation &&
        !route.finishSubmission(routeOld, acceptedReceipt(routeRequest), true) && route.restorePending(routeRequest, changedRoute),
        "same-account route change lost pending or accepted late callback");
}
void successfulBoundReceiptClearsPendingAndWrongBindingDoesNot()
{
    const auto scope = context(); ConnectionDiagnosticModel model; preview(model, scope);
    const auto request = beginSending(model, scope); durablePost(model, scope);
    auto wrong = acceptedReceipt(request); wrong.ticket->requestDigest[0] ^= 1U;
    expect(model.finishSubmission(model.snapshot().generation, wrong, true) && model.snapshot().state == State::ReceiptUnconfirmed &&
        model.snapshot().pendingOperation && model.snapshot().reason == Reason::InvalidObservation, "wrong bound typed receipt cleared pending");
    expect(model.restorePending(request, scope), "retry restore failed");
    static_cast<void>(beginSending(model, scope, request.idempotencyKey()));
    expect(model.beginPostAttempt(model.snapshot().generation, scope).has_value(), "durable restored retry unavailable");
    expect(model.finishSubmission(model.snapshot().generation, acceptedReceipt(request), true) && model.snapshot().state == State::Ticket &&
        !model.snapshot().pendingOperation && !model.snapshot().consentChecked, "confirmed matching ticket retained send authority");
    expect(model.beginCheck(scope, start() + 20s), "successful ticket retained unresolved-operation lock");
}
void protocolCapabilityAndRestartStayHonest()
{
    for (const auto unsupported : std::array{LocalDiagnosticProtocol::Hysteria2, LocalDiagnosticProtocol::Xray, LocalDiagnosticProtocol::Unknown}) {
        auto scope = context(); scope.protocol = unsupported; ConnectionDiagnosticModel model; model.contextChanged(scope, start());
        expect(model.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, std::nullopt).error == DiagnosticsPackageError::UnsupportedProtocol,
            "unsupported upload protocol silently became none");
    }
    auto none = context(); none.protocol = LocalDiagnosticProtocol::None;
    ConnectionDiagnosticModel local; preview(local, none);
    const auto canonical = local.preparePreview(DiagnosticPlatform::Windows, {0,3,47}, std::nullopt);
    expect(Json::parse(*canonical.canonicalBody)["protocol"].get<std::string>() == "none", "honest no-session protocol unavailable");
    auto awg = context(); awg.protocol = LocalDiagnosticProtocol::AmneziaWg;
    ConnectionDiagnosticModel original; preview(original, awg);
    const auto request = beginSending(original, awg);
    expect(original.pendingPersisted(original.snapshot().generation, true), "persist failed");
    ConnectionDiagnosticModel restart;
    expect(restart.restorePending(request, awg) && restart.snapshot().state == State::Preview && restart.snapshot().pendingOperation &&
        !restart.snapshot().consentChecked && !restart.beginPostAttempt(restart.snapshot().generation, awg) && !restart.runDeadline(),
        "restart auto-posted consent or launched native check");
}
void protectedHistoricalRestoreAndAcknowledgedDiscard()
{
    const auto scope = context(); ConnectionDiagnosticModel original; preview(original, scope);
    const auto request = beginSending(original, scope);
    expect(original.pendingPersisted(original.snapshot().generation, true), "persist failed");
    auto historical = *acceptedReceipt(request).ticket;
    // Expired metadata is informational only after the runtime proves a
    // protected prior acceptance. The FreshOnly contract tests separately
    // reject first-seen expired network receipts before any floor write.
    historical.issuedAt = std::chrono::system_clock::time_point{};
    historical.metadataExpiresAt = historical.issuedAt + 60s;
    ConnectionDiagnosticModel reopened;
    expect(reopened.restorePending(request, scope) && reopened.restorePreviouslyAccepted(historical, scope) &&
        reopened.snapshot().state == State::Ticket && !reopened.snapshot().pendingOperation &&
        !reopened.snapshot().consentChecked && !reopened.beginPostAttempt(reopened.snapshot().generation, scope),
        "protected historical view fabricated Sending/POST authority");
    ConnectionDiagnosticModel mismatch; expect(mismatch.restorePending(request, scope), "pending restore failed");
    auto wrong = historical; wrong.requestDigest[0] ^= 1U;
    expect(!mismatch.restorePreviouslyAccepted(wrong, scope) && mismatch.snapshot().pendingOperation, "historical other operation erased current pending");
    auto otherScope = scope; ++otherScope.accountGeneration;
    expect(!mismatch.restorePreviouslyAccepted(historical, otherScope), "historical pending crossed device/account scope");
    // The runtime separately verifies durable-store failures before invoking
    // this local transition. This pure model has no persistence callbacks.
    const auto before = mismatch.snapshot().generation;
    expect(!mismatch.discardPending(otherScope), "other scope discarded current pending");
    expect(mismatch.discardPending(scope) && mismatch.snapshot().state == State::Idle &&
        !mismatch.snapshot().pendingOperation && !mismatch.snapshot().consentChecked &&
        mismatch.snapshot().generation != before && !mismatch.discardPending(scope), "acknowledged discard retained authority or was not bounded");
    expect(!original.discardPending(scope) && !original.restorePreviouslyAccepted(historical, scope),
        "in-flight send was silently discarded/restored");
    ConnectionDiagnosticModel checking; expect(checking.beginCheck(scope, start()), "check failed");
    expect(!checking.restorePreviouslyAccepted(historical, scope), "historical view replaced active native check");
}
void explicitRetryResumesExactRevisionWithoutConsent()
{
    const auto scope = context(); ConnectionDiagnosticModel model; preview(model, scope);
    const auto revision = model.snapshot().previewRevision;
    const auto request = beginSending(model, scope); durablePost(model, scope);
    const DiagnosticsReceiptAcceptance failed{.error = DiagnosticsReceiptError::TrustFailure, .trustError = SignedPolicyError::InvalidJson};
    expect(model.finishSubmission(model.snapshot().generation, failed, true), "send failure failed");
    auto wrongScope = scope; ++wrongScope.routeGeneration;
    expect(!model.resumePendingPreview(wrongScope, revision) && !model.resumePendingPreview(scope, revision + 1U) &&
        model.snapshot().state == State::ReceiptUnconfirmed && model.snapshot().pendingOperation,
        "wrong-context/revision Retry changed pending");
    expect(model.resumePendingPreview(scope, revision) && model.snapshot().previewRevision == revision &&
        model.snapshot().state == State::Preview && !model.snapshot().consentChecked, "Retry changed preview/reused old consent");
    expect(model.beginSubmission(request.idempotencyKey(), scope).error == DiagnosticsPackageError::MissingConsent,
        "resume alone authorized upload");
    expect(model.setConsent(true, revision), "new literal Retry consent rejected");
    const auto repeated = model.beginSubmission(request.idempotencyKey(), scope);
    expect(repeated.accepted() && repeated.request->canonicalBody() == request.canonicalBody() &&
        repeated.request->requestDigest() == request.requestDigest() && !model.resumePendingPreview(scope, revision),
        "explicit Retry changed pending body/key or resumed in-flight send");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"no automatic work explicit Idle preview", noAutomaticWorkAndExplicitIdlePreview},
        {"stage order evidence measured duration", exactStageOrderEvidenceAndMeasuredDuration},
        {"retrospective native times original budget", orderedRetrospectiveNativeTimesDoNotReanchor},
        {"shared budget stage deadlines", originalBudgetAndStageDeadlines},
        {"time overlap future generation fences", temporalFenceOverlapFutureAndGeneration},
        {"explicit skip failures limitations", skipAndFailureRemainExplicitWithoutSyntheticPass},
        {"cancel completed evidence late callbacks", cancellationKeepsCompletedEvidenceAndFencesLate},
        {"preview revision consent no account", previewRevisionConsentAndNoAccount},
        {"durable pending before single POST", durablePendingMustPrecedeSinglePost},
        {"expired receipt exact explicit retry", expiredReceiptRetainsExactBodyKeyForExplicitRetry},
        {"send cancel late receipt pending", sendCancelDropsLateReceiptAndRetainsPending},
        {"account device route authority fences", accountDeviceAndRouteChangesFenceAuthority},
        {"matching receipt clears pending", successfulBoundReceiptClearsPendingAndWrongBindingDoesNot},
        {"protocol capability honest restart", protocolCapabilityAndRestartStayHonest},
        {"protected history explicit durable discard", protectedHistoricalRestoreAndAcknowledgedDiscard},
        {"explicit Retry exact revision fresh consent", explicitRetryResumesExactRevisionWithoutConsent},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
