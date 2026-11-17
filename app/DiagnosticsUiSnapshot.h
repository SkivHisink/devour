#pragma once

#include "diagnostics/ConnectionDiagnosticModel.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace devour::app {

enum class DiagnosticSource { Connection, Notices, ServerStatus };
enum class DiagnosticUiError {
    None, CapabilityUnavailable, AuthenticationRequired, SessionChanged,
    UnsupportedUploadProtocol, InvalidPackage, PendingConflict, StorageFailure,
    DailyLimit, TransportFailure, RequestInProgress, InvalidResponse,
    VerificationFailed, ReceiptExpired, IdempotencyConflict, ClipboardUnavailable,
    Cancelled, InvalidState,
};
[[nodiscard]] std::string_view diagnosticUiErrorCode(DiagnosticUiError) noexcept;

struct DiagnosticUiFence {
    // accountGeneration is the combined scope counter: account OR credential
    // audience changes increment it. deviceGeneration is an additional root
    // fence, never an identifier; portable model.account uses the combined one.
    std::uint64_t accountGeneration{0};
    std::uint64_t deviceGeneration{0};
    std::uint64_t routeGeneration{0};
    std::uint64_t operationGeneration{0};
    [[nodiscard]] bool operator==(const DiagnosticUiFence&) const = default;
};

class ImmutableDiagnosticsPreview {
public:
    // Validates exact allowlisted canonical ASCII bytes again at this redacted
    // boundary. These factories are C++ seams, never QML payload setters.
    [[nodiscard]] static std::optional<ImmutableDiagnosticsPreview> fromSerialization(
        const client::DiagnosticsPackageSerialization&,std::uint64_t revision,
        DiagnosticUiFence,bool includeCounters);
    [[nodiscard]] static std::optional<ImmutableDiagnosticsPreview> fromPrepared(
        const client::PreparedDiagnosticsRequest&,std::uint64_t revision,
        DiagnosticUiFence,bool includeCounters);
    [[nodiscard]] std::string_view canonicalBody() const noexcept { return body_; }
    [[nodiscard]] std::uint64_t revision() const noexcept { return revision_; }
    [[nodiscard]] const DiagnosticUiFence& fence() const noexcept { return fence_; }
    [[nodiscard]] bool includeCounters() const noexcept { return includeCounters_; }
private:
    ImmutableDiagnosticsPreview(std::string body,std::uint64_t revision,DiagnosticUiFence fence,bool counters)
        : body_(std::move(body)),revision_(revision),fence_(fence),includeCounters_(counters) {}
    std::string body_;
    std::uint64_t revision_{0};
    DiagnosticUiFence fence_;
    bool includeCounters_{false};
};

class PreviouslyAcceptedDiagnosticsReceipt {
public:
    // Only typed core acceptance/protected previously-accepted linkage enters
    // runtime. No raw receipt bytes/audience/digest survive this UI adapter.
    [[nodiscard]] static std::optional<PreviouslyAcceptedDiagnosticsReceipt> fromAcceptance(
        const client::DiagnosticsReceiptAcceptance&,DiagnosticUiFence,
        std::chrono::steady_clock::time_point retentionDeadline,bool historical=false);
    [[nodiscard]] std::string_view ticket() const noexcept { return ticket_; }
    [[nodiscard]] std::chrono::system_clock::time_point retentionExpiresAt() const noexcept { return retentionExpiresAt_; }
    [[nodiscard]] std::chrono::steady_clock::time_point retentionDeadline() const noexcept { return retentionDeadline_; }
    [[nodiscard]] const DiagnosticUiFence& fence() const noexcept { return fence_; }
    [[nodiscard]] bool historical() const noexcept { return historical_; }
private:
    PreviouslyAcceptedDiagnosticsReceipt(std::string ticket,std::chrono::system_clock::time_point expiry,
        std::chrono::steady_clock::time_point deadline,DiagnosticUiFence fence,bool historical)
        : ticket_(std::move(ticket)),retentionExpiresAt_(expiry),retentionDeadline_(deadline),fence_(fence),historical_(historical) {}
    std::string ticket_;
    std::chrono::system_clock::time_point retentionExpiresAt_;
    std::chrono::steady_clock::time_point retentionDeadline_;
    DiagnosticUiFence fence_;
    bool historical_{false};
};

struct DiagnosticUiSnapshot {
    DiagnosticUiFence fence;
    diagnostics::ConnectionDiagnosticSnapshot model;
    bool checkAvailable{false};
    bool previewPreparationAvailable{false};
    bool authenticatedSubmissionAvailable{false};
    bool unresolvedPending{false};
    std::optional<ImmutableDiagnosticsPreview> preview;
    std::optional<PreviouslyAcceptedDiagnosticsReceipt> receipt;
    DiagnosticUiError error{DiagnosticUiError::None};
    std::optional<std::chrono::steady_clock::time_point> retryNotBefore;
};

struct StartDiagnosticCheck { DiagnosticUiFence expected; };
struct PollDiagnosticCheck { DiagnosticUiFence expected; };
struct PrepareDiagnosticPreview { DiagnosticUiFence expected; bool includeCounters{false}; };
struct ConfirmDiagnosticSubmission { DiagnosticUiFence expected; std::uint64_t previewRevision{0}; bool userConsented{false}; };
struct RetryDiagnosticSubmission { DiagnosticUiFence expected; std::uint64_t previewRevision{0}; bool userConsented{false}; };
struct CancelDiagnosticUiOperation { DiagnosticUiFence expected; };
struct DiscardPendingDiagnostics { DiagnosticUiFence expected; std::uint64_t previewRevision{0}; bool acknowledgedPossibleDelivery{false}; };
using DiagnosticUiCommand=std::variant<StartDiagnosticCheck,PollDiagnosticCheck,PrepareDiagnosticPreview,
    ConfirmDiagnosticSubmission,RetryDiagnosticSubmission,CancelDiagnosticUiOperation,DiscardPendingDiagnostics>;

} // namespace devour::app
