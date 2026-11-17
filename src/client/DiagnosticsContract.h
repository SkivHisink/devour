#pragma once

#include "client/SignedPolicy.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

enum class DiagnosticPlatform { Windows, Android, Ios, Macos, Linux, Unknown };
enum class DiagnosticUploadProtocol { WireGuard, AmneziaWg, None };
enum class DiagnosticStage { Dns, Entry, Exit, Connectivity, Api };
enum class DiagnosticResult { Ok, Failed, Timeout, Skipped };
enum class DiagnosticError { None, DnsFailed, EntryUnreachable, ExitUnreachable, Timeout, ApiUnavailable, ProtocolError };
struct DiagnosticCheck {
    DiagnosticStage stage{DiagnosticStage::Dns};
    DiagnosticResult result{DiagnosticResult::Skipped};
    DiagnosticError error{DiagnosticError::None};
    std::uint32_t durationMs{0};
};
struct DiagnosticCounters {
    std::optional<std::uint64_t> txBytes;
    std::optional<std::uint64_t> rxBytes;
    std::optional<std::uint32_t> switches;
};
struct DiagnosticsPackage {
    DiagnosticPlatform platform{DiagnosticPlatform::Unknown};
    profile::SemanticVersion appVersion;
    DiagnosticUploadProtocol protocol{DiagnosticUploadProtocol::None};
    std::vector<DiagnosticCheck> checks;
    // Absence and an explicitly present empty object have different bindings.
    std::optional<DiagnosticCounters> counters;
};
enum class DiagnosticsPackageError {
    None, InvalidShape, InvalidJson, DuplicateKey, TooLarge, TooDeep, TooManyNodes,
    InvalidEnum, InvalidVersion, InvalidCounter, InvalidDuration, InvalidCheckSemantics,
    InvalidIdempotencyKey, MissingConsent, CryptoFailure, InvalidState, UnsupportedProtocol,
    PendingOperation,
};
struct DiagnosticsPackageParse {
    std::optional<DiagnosticsPackage> package;
    DiagnosticsPackageError error{DiagnosticsPackageError::None};
    [[nodiscard]] bool accepted() const noexcept;
};
struct DiagnosticsPackageSerialization {
    std::optional<std::string> canonicalBody;
    DiagnosticsPackageError error{DiagnosticsPackageError::None};
    [[nodiscard]] bool accepted() const noexcept;
};
class DiagnosticsIdempotencyKey {
public:
    [[nodiscard]] static std::optional<DiagnosticsIdempotencyKey> parse(std::string_view value);
    [[nodiscard]] std::string_view value() const noexcept;
private:
    explicit DiagnosticsIdempotencyKey(std::string value);
    std::string value_;
};
using DiagnosticsRequestDigest = std::array<std::uint8_t, 32>;
struct DiagnosticsRequestPreparation;
class PreparedDiagnosticsRequest;
[[nodiscard]] DiagnosticsRequestPreparation prepareDiagnosticsRequest(
    const DiagnosticsPackage&, const DiagnosticsIdempotencyKey&);
class PreparedDiagnosticsRequest {
public:
    [[nodiscard]] const DiagnosticsPackage& package() const noexcept;
    [[nodiscard]] std::string_view canonicalBody() const noexcept;
    [[nodiscard]] const DiagnosticsIdempotencyKey& idempotencyKey() const noexcept;
    [[nodiscard]] const DiagnosticsRequestDigest& requestDigest() const noexcept;
    [[nodiscard]] std::string requestDigestHex() const;
private:
    friend DiagnosticsRequestPreparation prepareDiagnosticsRequest(
        const DiagnosticsPackage&, const DiagnosticsIdempotencyKey&);
    PreparedDiagnosticsRequest(DiagnosticsPackage, std::string,
        DiagnosticsIdempotencyKey, DiagnosticsRequestDigest);
    DiagnosticsPackage package_;
    std::string canonicalBody_;
    DiagnosticsIdempotencyKey key_;
    DiagnosticsRequestDigest digest_;
};
struct DiagnosticsRequestPreparation {
    std::optional<PreparedDiagnosticsRequest> request;
    DiagnosticsPackageError error{DiagnosticsPackageError::None};
    [[nodiscard]] bool accepted() const noexcept;
};
// Emits intended consent:true preview data; it grants no permission to send.
[[nodiscard]] DiagnosticsPackageSerialization serializeDiagnosticsPackage(const DiagnosticsPackage&);
// Strict server-shaped parser for public fixtures/protected pending journals.
// Preparation additionally requires client-side check/result consistency.
[[nodiscard]] DiagnosticsPackageParse parseDiagnosticsPackage(std::string_view document);
[[nodiscard]] bool diagnosticCheckConsistent(const DiagnosticCheck&) noexcept;
[[nodiscard]] std::string_view diagnosticPlatformCode(DiagnosticPlatform) noexcept;
[[nodiscard]] std::string_view diagnosticUploadProtocolCode(DiagnosticUploadProtocol) noexcept;
[[nodiscard]] std::string_view diagnosticStageCode(DiagnosticStage) noexcept;
[[nodiscard]] std::string_view diagnosticResultCode(DiagnosticResult) noexcept;
[[nodiscard]] std::string_view diagnosticErrorCode(DiagnosticError) noexcept;

struct DiagnosticsTicket {
    std::string ticket; // Validated RB-[A-Z0-9]{12,32} only.
    std::uint64_t version{0};
    std::string audience; // Internal worker scope; not preview/package/QML.
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point metadataExpiresAt;
    std::chrono::system_clock::time_point asOf;
    std::chrono::system_clock::time_point retentionExpiresAt;
    DiagnosticsRequestDigest requestDigest{};
    [[nodiscard]] bool metadataFreshAt(std::chrono::system_clock::time_point now) const noexcept;
};
enum class DiagnosticsReceiptError { None, InvalidTransportStatus, InvalidRequestBinding, BindingMismatch, TrustFailure, ReceiptExpired };
struct DiagnosticsReceiptAcceptance {
    std::optional<DiagnosticsTicket> ticket;
    DiagnosticsReceiptError error{DiagnosticsReceiptError::None};
    SignedPolicyError trustError{SignedPolicyError::None};
    bool idempotent{false};
    [[nodiscard]] bool accepted() const noexcept;
};
struct DiagnosticsReceiptPolicy { std::string expectedDeviceId; };
class ClientDiagnosticsReceiptTrustService {
public:
    ClientDiagnosticsReceiptTrustService(SignedPolicyTrustService&, DiagnosticsReceiptPolicy);
    // Only HTTP201, no ETag requirement. Binding is verified BEFORE floor.
    // First-seen expired receipts never return a ticket (FreshOnly).
    [[nodiscard]] DiagnosticsReceiptAcceptance acceptCreatedReceipt(
        std::uint16_t httpStatus, std::string_view signedReceipt,
        const PreparedDiagnosticsRequest& expectedRequest);
private:
    SignedPolicyTrustService& trust_;
    DiagnosticsReceiptPolicy policy_;
};

} // namespace devour::client
