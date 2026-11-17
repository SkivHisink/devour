#pragma once

#include "client/DiagnosticsContract.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>

namespace devour::diagnostics {

enum class LocalDiagnosticProtocol { None, WireGuard, AmneziaWg, Hysteria2, Xray, Unknown };
enum class LocalDiagnosticReason {
    None, NoActiveSession, UnsupportedPlatform, UnsupportedProtocol, AgentCapabilityUnavailable,
    StaleObservation, Cancelled, AccountChanged, RouteChanged, UnprovenBinding,
    InconclusiveProxy, PartialFaultDomain, BudgetExhausted, InvalidObservation,
    NoConsent, PendingOperation, PendingStoreFailure,
};
enum class ConnectionDiagnosticState { Idle, Checking, Results, Preview, Sending, Ticket, Cancelled, SendFailed, ReceiptUnconfirmed };
struct DiagnosticGeneration {
    // Combined diagnostic scope counter: bumps on account OR device change.
    std::uint64_t account{0};
    std::uint64_t route{0};
    std::uint64_t operation{0};
    [[nodiscard]] bool operator==(const DiagnosticGeneration&) const = default;
};
struct DiagnosticSessionContext {
    std::uint64_t accountGeneration{0};
    std::uint64_t routeGeneration{0};
    bool enrolledAccountAvailable{false};
    LocalDiagnosticProtocol protocol{LocalDiagnosticProtocol::None};
};
struct DiagnosticProbeBudget {
    std::chrono::milliseconds total{15000};
    std::chrono::milliseconds perStage{3000};
};
struct DiagnosticProbeRequest {
    DiagnosticGeneration generation;
    client::DiagnosticStage stage{client::DiagnosticStage::Dns};
    std::chrono::steady_clock::time_point startedAt;
    std::chrono::steady_clock::time_point deadline;
};
enum class DiagnosticEvidence { None, BoundDns, AuthenticatedEngineHandshakePeerRx, BoundEgress, BoundHttps204, FreshAuthenticatedApi };
struct DiagnosticProbeObservation {
    DiagnosticGeneration generation;
    client::DiagnosticStage stage{client::DiagnosticStage::Dns};
    client::DiagnosticResult result{client::DiagnosticResult::Skipped};
    client::DiagnosticError error{client::DiagnosticError::None};
    DiagnosticEvidence evidence{DiagnosticEvidence::None};
    LocalDiagnosticReason reason{LocalDiagnosticReason::None};
    std::chrono::steady_clock::time_point startedAt;
    std::chrono::steady_clock::time_point completedAt;
    bool actuallyStarted{false};
};
enum class DiagnosticStageProgress { Waiting, Running, Complete };
struct DiagnosticStageView {
    client::DiagnosticStage stage{client::DiagnosticStage::Dns};
    DiagnosticStageProgress progress{DiagnosticStageProgress::Waiting};
    std::optional<client::DiagnosticCheck> check;
    LocalDiagnosticReason reason{LocalDiagnosticReason::None};
};
struct ConnectionDiagnosticSnapshot {
    ConnectionDiagnosticState state{ConnectionDiagnosticState::Idle};
    DiagnosticGeneration generation;
    std::array<DiagnosticStageView, 4> stages;
    std::uint64_t previewRevision{0};
    std::uint64_t consentRevision{0};
    bool consentChecked{false};
    bool pendingOperation{false};
    LocalDiagnosticReason reason{LocalDiagnosticReason::None};
};
class ConnectionDiagnosticModel {
public:
    ConnectionDiagnosticModel();
    [[nodiscard]] const ConnectionDiagnosticSnapshot& snapshot() const noexcept;
    [[nodiscard]] bool beginCheck(const DiagnosticSessionContext&,
        std::chrono::steady_clock::time_point now, DiagnosticProbeBudget = {});
    [[nodiscard]] std::optional<DiagnosticProbeRequest> beginNextStage(
        const DiagnosticSessionContext&, std::chrono::steady_clock::time_point now);
    [[nodiscard]] bool observe(const DiagnosticProbeObservation&,
        const DiagnosticSessionContext&, std::chrono::steady_clock::time_point now);
    // For one authenticated service job that executes all four stages. Uses
    // exact captured native starts/completions, not polling time as a new start.
    // Enforces original run deadline, ordered stages and positive evidence.
    [[nodiscard]] bool observeRetrospective(const DiagnosticProbeObservation&,
        const DiagnosticSessionContext&, std::chrono::steady_clock::time_point now);
    [[nodiscard]] std::optional<DiagnosticGeneration> cancelCheck(
        LocalDiagnosticReason, std::chrono::steady_clock::time_point now);
    [[nodiscard]] std::optional<DiagnosticGeneration> budgetExpired(std::chrono::steady_clock::time_point now);
    void contextChanged(const DiagnosticSessionContext&, std::chrono::steady_clock::time_point now);
    [[nodiscard]] client::DiagnosticsPackageSerialization preparePreview(client::DiagnosticPlatform,
        profile::SemanticVersion, std::optional<client::DiagnosticCounters> selectedCounters);
    [[nodiscard]] bool setConsent(bool checked, std::uint64_t previewRevision);
    [[nodiscard]] client::DiagnosticsRequestPreparation beginSubmission(
        const client::DiagnosticsIdempotencyKey&, const DiagnosticSessionContext&);
    [[nodiscard]] bool pendingPersisted(DiagnosticGeneration, bool success);
    [[nodiscard]] std::optional<client::PreparedDiagnosticsRequest> beginPostAttempt(
        DiagnosticGeneration, const DiagnosticSessionContext&);
    [[nodiscard]] bool finishSubmission(DiagnosticGeneration,
        const client::DiagnosticsReceiptAcceptance&, bool deliveryMayHaveOccurred);
    [[nodiscard]] std::optional<DiagnosticGeneration> cancelSubmission(
        bool deliveryMayHaveOccurred, std::chrono::steady_clock::time_point now);
    [[nodiscard]] bool restorePending(const client::PreparedDiagnosticsRequest&, const DiagnosticSessionContext&);
    // Explicit retry only: preserves the exact retained preview/body/key and
    // revision, clears consent, and grants no permission to POST by itself.
    [[nodiscard]] bool resumePendingPreview(const DiagnosticSessionContext&, std::uint64_t expectedPreviewRevision);
    // Runtime calls this only after validating protected prior acceptance,
    // original request/scope linkage and the informational retention lease.
    // It does not accept or authenticate a raw/expired network receipt.
    [[nodiscard]] bool restorePreviouslyAccepted(const client::DiagnosticsTicket&, const DiagnosticSessionContext&);
    // Runtime requires explicit user acknowledgement and a successful durable
    // journal discard BEFORE this local state transition. No I/O is performed.
    [[nodiscard]] bool discardPending(const DiagnosticSessionContext&);
    [[nodiscard]] std::optional<std::chrono::steady_clock::time_point> runDeadline() const noexcept;
private:
    [[nodiscard]] bool sameContext(const DiagnosticSessionContext&) const noexcept;
    [[nodiscard]] bool nextGeneration() noexcept;
    [[nodiscard]] bool observeImpl(const DiagnosticProbeObservation&, const DiagnosticSessionContext&,
        std::chrono::steady_clock::time_point, bool retrospective);
    void resetStages() noexcept;
    void invalidateConsent() noexcept;
    ConnectionDiagnosticSnapshot snapshot_;
    DiagnosticSessionContext context_;
    DiagnosticProbeBudget budget_;
    std::optional<std::chrono::steady_clock::time_point> runStart_;
    std::optional<std::chrono::steady_clock::time_point> runDeadline_;
    std::optional<std::chrono::steady_clock::time_point> previousCompletion_;
    std::optional<DiagnosticProbeRequest> activeStage_;
    std::size_t nextStage_{0};
    std::optional<client::DiagnosticsPackage> preview_;
    std::optional<client::PreparedDiagnosticsRequest> pending_;
    bool pendingDurable_{false};
    bool postStarted_{false};
    bool pendingScopeCurrent_{true};
};
[[nodiscard]] std::optional<client::DiagnosticUploadProtocol> diagnosticUploadProtocol(LocalDiagnosticProtocol) noexcept;

} // namespace devour::diagnostics
