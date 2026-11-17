#pragma once

#include "agent/LocalAgentContract.h"

#include <QByteArray>
#include <QList>
#include <QPair>
#include <QUrl>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <stop_token>

namespace devour::client {

enum class ClientApiTransportMode { HttpsTcp = 1, Http3Udp = 2 };
enum class ClientApiTrustMode { CertificateAuthority = 1, LeafSha256 = 2, SpkiSha256 = 3 };

// Pins are an explicit, out-of-band configuration, never a peer-provided value
// or a fallback from failed CA verification. Leaf pins are HTTP/3-only; SPKI
// pins use canonical "sha256/<base64 32 bytes>" in both supported transports.
[[nodiscard]] bool isValidClientApiTrustConfiguration(
    ClientApiTransportMode transportMode, ClientApiTrustMode trustMode,
    std::string_view trustedCaPem, std::string_view leafCertificateSha256,
    std::string_view spkiPin = {}) noexcept;

struct QtClientApiUdpConfiguration {
    std::filesystem::path helperPath;
    std::string expectedSha256;
};

struct QtClientApiUdpRequest {
    QByteArray method;
    QUrl url;
    QList<QPair<QByteArray, QByteArray>> headers;
    QByteArray body;
    QByteArray trustedCaPem;
    std::chrono::milliseconds deadline{15000};
    std::stop_token stopToken{};
    std::optional<std::chrono::steady_clock::time_point> absoluteDeadline;
    bool allowLegacySchemaRetry{true};
    std::size_t maximumResponseBytes{1024U * 1024U};
    std::size_t maximumResponseHeaderBytes{32U * 1024U};
    std::optional<agent::LocalAgentTunnelRoute> route;
    ClientApiTrustMode trustMode{ClientApiTrustMode::CertificateAuthority};
    std::string leafCertificateSha256;
    std::string spkiSha256;
    ~QtClientApiUdpRequest();
};

enum class QtClientApiUdpError { None, Unavailable, InvalidResponse, Cancelled };
// Fixed admitted helper error_code values, recorded numerically. No arbitrary
// helper output or error text crosses the diagnostic boundary.
enum class QtClientApiUdpHelperError : std::uint32_t {
    None, InvalidRequest, InvalidUrl, InvalidHeaders, InvalidCa, RouteUnavailable,
    UnsupportedRoute, Deadline, TlsVerification, Http3Unavailable,
    ResponseTooLarge, RedirectRejected, Cancelled, Internal,
};
// Local-only bounded diagnostic classes. These never expose a path, payload,
// credential or helper text and do not relax executable admission.
enum class QtClientApiUdpLocalFailure : std::uint32_t {
    None, RequestInvalid, HelperPath, HelperMissing, HelperAccess,
    HelperIntegrity, HelperBusy, HelperStart, HelperIo, Deadline, UnsupportedPlatform,
    // The child has not executed: no request bytes could reach the service.
    // Keep HelperIo for failures after ResumeThread, where delivery is unknown.
    HelperPreExecutionIo,
    // The child executed and terminated with a nonzero exit code. This is a
    // local transport failure; it does not establish whether HTTP was sent.
    HelperExited,
};

struct QtClientApiUdpDiagnostics {
    std::uint64_t sentDatagrams{0};
    std::uint64_t writeAttempts{0};
    std::uint64_t writeErrors{0};
    std::uint64_t rawReceivedDatagrams{0};
    std::uint64_t acceptedDatagrams{0};
    std::uint64_t rejectedPeerDatagrams{0};
    std::uint32_t firstSentMilliseconds{0};
    std::uint32_t firstRawReceivedMilliseconds{0};
    std::uint32_t firstAcceptedMilliseconds{0};
    std::uint32_t socketMode{0};
    std::uint32_t failureStage{0};
};

struct QtClientApiUdpResponse {
    int status{0};
    QList<QPair<QByteArray, QByteArray>> headers;
    QByteArray body;
    QtClientApiUdpError error{QtClientApiUdpError::Unavailable};
    QtClientApiUdpHelperError helperError{QtClientApiUdpHelperError::None};
    QtClientApiUdpLocalFailure localFailure{QtClientApiUdpLocalFailure::None};
    std::uint32_t nativeError{0U};
    std::optional<std::uint32_t> helperExitCode;
    bool diagnosticsAvailable{false};
    bool legacyInvalidRequest{false};
    QtClientApiUdpDiagnostics diagnostics;
    QtClientApiUdpResponse() = default;
    QtClientApiUdpResponse(const QtClientApiUdpResponse&) = delete;
    QtClientApiUdpResponse& operator=(const QtClientApiUdpResponse&) = delete;
    QtClientApiUdpResponse(QtClientApiUdpResponse&&) noexcept;
    QtClientApiUdpResponse& operator=(QtClientApiUdpResponse&&) noexcept;
    ~QtClientApiUdpResponse();
};

// True only when local admission or bounded helper diagnostics prove that no
// authenticated HTTP request could have reached the service. A missing reply,
// helper deadline or post-handshake failure alone is never that evidence.
[[nodiscard]] bool qtClientApiUdpRequestKnownNotDelivered(
    const QtClientApiUdpResponse& response) noexcept;

// An Unavailable response can leave delivery ambiguous. Retrying requires an
// independently trusted HTTPS identity, remaining total operation budget, a
// replay-safe operation and a fresh DPoP proof, enforced by the API caller.
// Proven non-delivery also permits retry without claiming replay safety.
[[nodiscard]] bool qtClientApiUdpRequestMayRetryOverHttps(
    const QtClientApiUdpResponse& response, bool replaySafeRequest) noexcept;

// Windows only. Executes the exact hash-pinned regular local binary with one
// fixed argument, private pipes and a bounded job lifetime. No shell, proxy,
// environment transport configuration, TCP fallback, or diagnostic text.
[[nodiscard]] QtClientApiUdpResponse performQtClientApiUdpRequest(
    const QtClientApiUdpConfiguration& configuration,
    const QtClientApiUdpRequest& request) noexcept;

} // namespace devour::client
