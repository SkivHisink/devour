#pragma once

#ifdef _WIN32

#include "agent/DiagnosticActor.h"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

[[nodiscard]] std::optional<std::wstring>
currentProcessUserSid();

[[nodiscard]] std::optional<std::string>
fileSha256(const std::filesystem::path& path);

// Hash an exact, non-reparse file handle that denies write and delete sharing.
// Retain the result through image mapping and hold the trusted path separately.
[[nodiscard]] std::shared_ptr<void> holdWindowsVerifiedImage(
    const std::filesystem::path& path, std::string_view expectedSha256) noexcept;

// Numeric observations of the process-image admission cache only. No paths,
// SIDs, process IDs or image bytes leave this read-only measurement seam.
struct WindowsProcessImageHashStatistics {
    std::uint64_t bytesRead{}, hashes{}, cacheHits{};
    std::size_t entries{}, retainedImages{};
};
[[nodiscard]] WindowsProcessImageHashStatistics windowsProcessImageHashStatistics();

// Request-local counters avoid attributing another pipe lane's cache hit or
// hash to this admission. The observer is TLS and never stores image facts.
struct WindowsProcessImageHashObservation { std::uint64_t bytesRead{}, hashes{}, cacheHits{}; };
inline thread_local WindowsProcessImageHashObservation* processImageHashObservation = nullptr;
class WindowsProcessImageHashObservationScope final {
public:
    explicit WindowsProcessImageHashObservationScope(WindowsProcessImageHashObservation& target) noexcept
        : previous_(processImageHashObservation) { processImageHashObservation = &target; }
    ~WindowsProcessImageHashObservationScope() { processImageHashObservation = previous_; }
private:
    WindowsProcessImageHashObservation* previous_;
};

[[nodiscard]] std::optional<std::filesystem::path>
currentProcessImagePath();

[[nodiscard]] std::optional<std::string>
currentProcessImageSha256();

[[nodiscard]] bool isCanonicalSha256(
    std::string_view value) noexcept;

// Two SHA-256 hex strings, compared ignoring case.
[[nodiscard]] bool sha256Equals(
    std::string_view left, std::string_view right) noexcept;

[[nodiscard]] bool processIdentityMatches(
    std::uint32_t processId,
    std::wstring_view expectedUserSid,
    std::string_view expectedImageSha256);

// Exact process/file admission uses a bounded held-image hash cache; token SID
// and the current process/file identity are still observed for every call.
// Diagnostic IPC uses one fixed deadline, including image-pin hashing. The
// deadline is checked around kernel/file calls and between bounded reads;
// individual synchronous OS/AV calls have no hard physical completion SLA.
[[nodiscard]] bool processIdentityMatchesBeforeDeadline(
    std::uint32_t processId, std::wstring_view expectedUserSid,
    std::string_view expectedImageSha256, std::chrono::steady_clock::time_point deadline);

// Kernel-derived process/token/logon/creation identity held until the actor
// and its outstanding job release it. No values are accepted from wire/UI.
// The caller token must have at least Medium integrity.
[[nodiscard]] std::optional<AuthenticatedDiagnosticActor> captureAuthenticatedDiagnosticActor(
    std::uint32_t processId, std::wstring_view expectedUserSid,
    std::string_view expectedImageSha256, std::uint64_t authorizationEpoch) noexcept;

// Service-private evidence and pure owner-key derivation. Native capture is
// the only production producer; test evidence cannot construct an actor.
// These fields never appear in public/wire diagnostic DTOs.
struct WindowsDiagnosticIdentityEvidence {
    std::wstring userSid;
    std::uint32_t logonLow{0U};
    std::uint32_t logonHigh{0U};
    std::uint32_t processId{0U};
    std::uint64_t creationTime{0U};
    std::uint64_t authorizationEpoch{0U};
    std::string verifiedImageSha256;
};
[[nodiscard]] std::optional<AuthenticatedDiagnosticActor::OwnerKey> diagnosticActorOwnerKeyFromEvidence(
    const WindowsDiagnosticIdentityEvidence&) noexcept;

struct WindowsProtectionPrincipalScope {
    AuthenticatedDiagnosticActor::OwnerKey principalDigest{};
    AuthenticatedDiagnosticActor::OwnerKey logonDigest{};
    [[nodiscard]] bool operator==(const WindowsProtectionPrincipalScope&) const noexcept = default;
};
// Pure derivation for native-capture evidence. This cannot construct a held
// authenticated actor; persisted protection never uses the process owner key.
[[nodiscard]] std::optional<WindowsProtectionPrincipalScope> protectionPrincipalScopeFromEvidence(
    const WindowsDiagnosticIdentityEvidence&) noexcept;

// Lets one user run processIdentityMatches() against this process from an
// unelevated token: query-limited and synchronize on the process, query on its token. Nothing
// else - no memory, handles or token use. Without it a LocalSystem service is
// opaque to a UAC-filtered user, who then cannot tell the real agent apart.
[[nodiscard]] bool grantProcessIdentityQuery(std::wstring_view userSid);
// Revoke only the exact SID's query grant on the current service process and
// its token. Held requests still need a fresh authorization-epoch check.
[[nodiscard]] bool revokeProcessIdentityQuery(std::wstring_view userSid);

} // namespace devour::agent

#endif
