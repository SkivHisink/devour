#include "client/QtNetworkClientApi.h"
#include "profile/ServerDescriptionJson.h"
#include "profile/ServerDirectoryMetadata.h"

#include "agent/LocalAgentContract.h"
#include "client/AccessKey.h"
#include "client/ClientEncoding.h"
#include "client/LocalNetworkInvite.h"
#include "client/LocalNetworkApi.h"
#include "client/QtTunnelBoundProxy.h"
#include "diagnostics/DiagnosticLog.h"
#include "profile/StorageSupport.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QDateTime>
#include <QEventLoop>
#include <QHostAddress>
#include <QLocale>
#include <QNetworkAccessManager>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QSslSocket>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QVariant>

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

using Json = nlohmann::json;
using ParseEvent = Json::parse_event_t;

constexpr std::size_t MinimumSecretSize = 32U;
constexpr std::size_t MaximumAccessTokenSize = 4096U;
constexpr std::size_t MaximumRefreshCredentialSize = 2048U;
constexpr std::size_t MaximumDpopProofSize = 4096U;
constexpr std::size_t MaximumEntityTagSize = 256U;
constexpr std::size_t MaximumKeyIdSize = 64U;
constexpr std::size_t MaximumNonceSize = 128U;
constexpr std::size_t MaximumProblemTitleSize = 128U;
constexpr std::chrono::milliseconds OriginProbeTcpStartDelay{1500};
// A full catalog can have 16 exits, each with 16 RTTs and 8 localized
// descriptions. The descriptions alone can take 72 KiB when non-BMP
// characters are escaped as UTF-16 surrogate pairs in compact JSON.
constexpr qsizetype MaximumExitsResponseSize = 128 * 1024;

// Stable diagnostic ordinals, never derived from URLs or caller text.
enum class ApiOperation : std::uint64_t {
    Catalog = 1U,
    EnrollmentChallenge = 2U,
    EnrollmentCompletion = 3U,
    SessionRefresh = 4U,
    ProfileFetch = 5U,
    ProfileReconcile = 6U,
    DeviceRevoke = 7U,
    SubscriptionFetch = 8U,
    ExitsFetch = 9U,
    ExitSelect = 10U,
    SignedMetadata = 11U,
    DiagnosticsSubmit = 12U,
    AccountDeviceRename = 13U,
    AccountDeviceRevoke = 14U,
    PairingClaim = 15U,
    PairingStatus = 16U,
    PairingCompletion = 17U,
    OriginProbe = 18U,
    LocalNetworks = 19U,
};

enum class ApiRouteOutcome : std::uint64_t {
    NotEvaluated = 0U,
    Direct = 1U,
    RequiredMissing = 2U,
    RejectedLoopbackOrigin = 3U,
    NativeProxyUnavailable = 4U,
    BoundProxySelected = 5U,
    UdpDirect = 6U,
    UdpBound = 7U,
    UdpUnavailable = 8U,
};

class ApiRequestTrace final {
public:
    ApiRequestTrace(ApiRequestTrace*& active, const ApiOperation operation,
        const bool routeRequired, const bool routeAvailable) noexcept
        : active_(active), previous_(active), operation_(operation),
          routeRequired_(routeRequired), routeAvailable_(routeAvailable),
          started_(std::chrono::steady_clock::now())
    {
        active_ = this;
        using diagnostics::Field;
        diagnostics::record(diagnostics::Event::ApiRequestStarted, {
            {Field::Operation, static_cast<std::uint64_t>(operation_)},
            {Field::RouteRequired, routeRequired_ ? 1U : 0U},
            {Field::RouteAvailable, routeAvailable_ ? 1U : 0U},
        });
    }

    ~ApiRequestTrace() noexcept
    {
        active_ = previous_;
        using diagnostics::Field;
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started_).count();
        diagnostics::record(diagnostics::Event::TunnelRouteSelected, {
            {Field::Operation, static_cast<std::uint64_t>(operation_)},
            {Field::RouteRequired, routeRequired_ ? 1U : 0U},
            {Field::RouteAvailable, routeAvailable_ ? 1U : 0U},
            {Field::Error, static_cast<std::uint64_t>(routeOutcome_)},
            {Field::Success, routeOutcome_ == ApiRouteOutcome::Direct ||
                routeOutcome_ == ApiRouteOutcome::BoundProxySelected ||
                routeOutcome_ == ApiRouteOutcome::UdpDirect ||
                routeOutcome_ == ApiRouteOutcome::UdpBound ? 1U : 0U},
        });
        diagnostics::record(diagnostics::Event::ApiRequestResult, {
            {Field::Operation, static_cast<std::uint64_t>(operation_)},
            {Field::HttpStatus, httpStatus_},
            {Field::ApiError, static_cast<std::uint64_t>(error_)},
            {Field::DurationMilliseconds, elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0U},
            {Field::RouteRequired, routeRequired_ ? 1U : 0U},
            {Field::RouteAvailable, routeAvailable_ ? 1U : 0U},
            {Field::Success, succeeded_ ? 1U : 0U},
        });
#if defined(__ANDROID__)
        // Only bounded enums, counters and transport flags cross into logcat.
        // Never include an origin, request identity, credential or response.
        __android_log_print(succeeded_ ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
            "DevourApi",
            "result op=%llu ok=%u api=%llu http=%llu net=%d tls=%u pin=%u timeout=%u route=%llu ms=%llu",
            static_cast<unsigned long long>(operation_), succeeded_ ? 1U : 0U,
            static_cast<unsigned long long>(error_),
            static_cast<unsigned long long>(httpStatus_), networkError_,
            tlsEstablished_ ? 1U : 0U, tlsRejected_ ? 1U : 0U,
            timedOut_ ? 1U : 0U,
            static_cast<unsigned long long>(routeOutcome_),
            static_cast<unsigned long long>(elapsed > 0 ? elapsed : 0));
#endif
    }

    ApiRequestTrace(const ApiRequestTrace&) = delete;
    ApiRequestTrace& operator=(const ApiRequestTrace&) = delete;

    void route(const ApiRouteOutcome value) noexcept { routeOutcome_ = value; }
    void httpStatus(const int value) noexcept
    {
        httpStatus_ = value >= 100 && value <= 599 ? static_cast<std::uint64_t>(value) : 0U;
    }
    void outcome(const ClientApiError error, const bool succeeded) noexcept
    {
        error_ = error;
        succeeded_ = succeeded;
    }
    void transport(const int networkError, const bool tlsEstablished,
        const bool tlsRejected, const bool timedOut) noexcept
    {
        networkError_ = networkError;
        tlsEstablished_ = tlsEstablished;
        tlsRejected_ = tlsRejected;
        timedOut_ = timedOut;
    }
    void udpDiagnostics(const QtClientApiUdpResponse& response) noexcept
    {
        using diagnostics::Field;
        if (response.helperExitCode) {
            diagnostics::record(diagnostics::Event::ApiUdpDiagnostics, {
                {Field::Operation, static_cast<std::uint64_t>(operation_)},
                {Field::UdpDiagnosticsAvailable, response.diagnosticsAvailable ? 1U : 0U},
                {Field::Error, static_cast<std::uint64_t>(response.localFailure)},
                {Field::SystemError, response.nativeError},
                {Field::HelperExitCode, *response.helperExitCode},
                {Field::UdpHelperError, static_cast<std::uint64_t>(response.helperError)},
            });
            return;
        }
        const auto& value = response.diagnostics;
        diagnostics::record(diagnostics::Event::ApiUdpDiagnostics, {
            {Field::Operation, static_cast<std::uint64_t>(operation_)},
            {Field::UdpDiagnosticsAvailable, response.diagnosticsAvailable ? 1U : 0U},
            {Field::Error, static_cast<std::uint64_t>(response.localFailure)},
            {Field::SystemError, response.nativeError},
            {Field::UdpHelperError, static_cast<std::uint64_t>(response.helperError)},
            {Field::UdpSocketMode, value.socketMode},
            {Field::UdpFailureStage, value.failureStage},
            {Field::UdpSentDatagrams, value.sentDatagrams},
            {Field::UdpWriteAttempts, value.writeAttempts},
            {Field::UdpWriteErrors, value.writeErrors},
            {Field::UdpRawReceivedDatagrams, value.rawReceivedDatagrams},
            {Field::UdpAcceptedDatagrams, value.acceptedDatagrams},
            {Field::UdpRejectedPeerDatagrams, value.rejectedPeerDatagrams},
            {Field::UdpFirstSentMilliseconds, value.firstSentMilliseconds},
            {Field::UdpFirstRawReceivedMilliseconds, value.firstRawReceivedMilliseconds},
            {Field::UdpFirstAcceptedMilliseconds, value.firstAcceptedMilliseconds},
        });
    }

private:
    ApiRequestTrace*& active_;
    ApiRequestTrace* previous_;
    ApiOperation operation_;
    bool routeRequired_;
    bool routeAvailable_;
    std::chrono::steady_clock::time_point started_;
    ApiRouteOutcome routeOutcome_{ApiRouteOutcome::NotEvaluated};
    std::uint64_t httpStatus_{0U};
    ClientApiError error_{ClientApiError::TransportFailure};
    bool succeeded_{false};
    int networkError_{0};
    bool tlsEstablished_{false};
    bool tlsRejected_{false};
    bool timedOut_{false};
};

class DuplicateKeyException final {
};

class NestingDepthException final {
};

void wipe(QByteArray& bytes) noexcept
{
    volatile char* cursor = bytes.data();
    for (qsizetype index = 0; index < bytes.size(); ++index) {
        cursor[index] = '\0';
    }
    bytes.clear();
}

class SensitiveByteArray final {
public:
    SensitiveByteArray() = default;

    explicit SensitiveByteArray(QByteArray bytes)
        : bytes_(std::move(bytes))
    {
    }

    SensitiveByteArray(const SensitiveByteArray&) = delete;
    SensitiveByteArray& operator=(const SensitiveByteArray&) = delete;

    SensitiveByteArray(SensitiveByteArray&& other) noexcept
        : bytes_(std::move(other.bytes_))
    {
    }

    SensitiveByteArray& operator=(SensitiveByteArray&& other) noexcept
    {
        if (this != &other) {
            wipe(bytes_);
            bytes_ = std::move(other.bytes_);
        }
        return *this;
    }

    ~SensitiveByteArray()
    {
        wipe(bytes_);
    }

    [[nodiscard]] QByteArray& bytes() noexcept
    {
        return bytes_;
    }

    [[nodiscard]] const QByteArray& bytes() const noexcept
    {
        return bytes_;
    }

private:
    QByteArray bytes_;
};

QDateTime httpDate(const QByteArray& value)
{
    if (value.isEmpty() || value.size() > 64) return {};
    const auto text = QString::fromLatin1(value.trimmed());
    // RFC 9110 HTTP-date: IMF-fixdate plus the two historical recipient forms.
    auto obsoleteText = text;
    const auto lastDash = obsoleteText.lastIndexOf(QLatin1Char('-'));
    if (lastDash >= 0 && lastDash + 3 < obsoleteText.size() && obsoleteText[lastDash + 3] == QLatin1Char(' ')) {
        bool converted = false;
        const auto shortYear = obsoleteText.mid(lastDash + 1, 2).toInt(&converted);
        if (converted) {
            const auto now = QDate::currentDate().year();
            auto year = (now / 100) * 100 + shortYear;
            if (year > now + 50) year -= 100;
            obsoleteText.replace(lastDash + 1, 2, QString::number(year));
        }
    }
    for (const auto& [candidate, format] : {
             std::pair{text, QStringLiteral("ddd, dd MMM yyyy HH:mm:ss 'GMT'")},
             std::pair{obsoleteText, QStringLiteral("dddd, dd-MMM-yyyy HH:mm:ss 'GMT'")},
             std::pair{text.simplified(), QStringLiteral("ddd MMM d HH:mm:ss yyyy")}}) {
        const auto wall = QLocale::c().toDateTime(candidate, format);
        if (!wall.isValid()) continue;
        return QDateTime(wall.date(), wall.time(), Qt::UTC);
    }
    return {};
}

std::optional<std::chrono::milliseconds> retryAfterDelay(const QByteArray& raw,
    const std::int64_t serverTimeUnixSeconds)
{
    const auto value = raw.trimmed();
    constexpr std::uint64_t maximumSeconds = 86400U;
    if (value.isEmpty()) return std::nullopt;
    std::uint64_t seconds = 0U;
    if (std::ranges::all_of(value, [](const char c) { return c >= '0' && c <= '9'; })) {
        // Saturation also accepts a valid delay-seconds value larger than uint64.
        for (const char c : value) seconds = (std::min)(maximumSeconds,
            seconds * 10U + static_cast<std::uint64_t>(c - '0'));
    } else {
        const auto date = httpDate(value);
        if (!date.isValid()) return std::nullopt;
        const auto base = serverTimeUnixSeconds > 0 ? serverTimeUnixSeconds : QDateTime::currentSecsSinceEpoch();
        const auto delta = date.toSecsSinceEpoch() - base;
        seconds = delta <= 0 ? 0U : (std::min)(maximumSeconds, static_cast<std::uint64_t>(delta));
    }
    return std::chrono::milliseconds(std::chrono::seconds(seconds));
}

struct HttpResponse {
    HttpResponse() = default;
    HttpResponse(const HttpResponse&) = delete;
    HttpResponse& operator=(const HttpResponse&) = delete;

    HttpResponse(HttpResponse&& other) noexcept
        : status(other.status)
        , contentType(std::move(other.contentType))
        , entityTag(std::move(other.entityTag))
        , retryAfter(std::move(other.retryAfter))
        , provisioningReason(std::move(other.provisioningReason))
        , serverTimeUnixSeconds(other.serverTimeUnixSeconds)
        , declaredBodyLength(other.declaredBodyLength)
        , body(std::move(other.body))
        , error(other.error)
    {
        other.status = 0;
        other.error = ClientApiError::None;
    }

    HttpResponse& operator=(HttpResponse&& other) noexcept
    {
        if (this != &other) {
            wipe(body);
            status = other.status;
            contentType = std::move(other.contentType);
            entityTag = std::move(other.entityTag);
            retryAfter = std::move(other.retryAfter);
            provisioningReason = std::move(other.provisioningReason);
            serverTimeUnixSeconds = other.serverTimeUnixSeconds;
            declaredBodyLength = other.declaredBodyLength;
            body = std::move(other.body);
            error = other.error;
            other.status = 0;
            other.error = ClientApiError::None;
        }
        return *this;
    }

    ~HttpResponse()
    {
        wipe(body);
    }

    int status{0};
    QByteArray contentType;
    QByteArray entityTag;
    std::optional<std::chrono::milliseconds> retryAfter;
    QByteArray provisioningReason;
    std::int64_t serverTimeUnixSeconds{0};
    std::optional<std::uint64_t> declaredBodyLength;
    QByteArray body;
    ClientApiError error{ClientApiError::None};
};

class RejectingCookieJar final : public QNetworkCookieJar {
public:
    explicit RejectingCookieJar(QObject* parent)
        : QNetworkCookieJar(parent)
    {
    }

protected:
    [[nodiscard]] QList<QNetworkCookie> cookiesForUrl(
        const QUrl&) const override
    {
        return {};
    }

    bool setCookiesFromUrl(
        const QList<QNetworkCookie>&,
        const QUrl&) override
    {
        return false;
    }
};

[[nodiscard]] bool isVisibleAscii(
    const std::string_view value,
    const std::size_t minimum,
    const std::size_t maximum) noexcept
{
    return value.size() >= minimum && value.size() <= maximum &&
        std::ranges::all_of(value, [](const unsigned char character) {
            return character >= 0x23U && character <= 0x7eU;
        });
}

[[nodiscard]] bool isVisibleAscii(
    const std::span<const std::uint8_t> value,
    const std::size_t minimum,
    const std::size_t maximum) noexcept
{
    return value.size() >= minimum && value.size() <= maximum &&
        std::ranges::all_of(value, [](const std::uint8_t character) {
            return character >= 0x23U && character <= 0x7eU;
        });
}

[[nodiscard]] bool isToken(
    const std::string_view value,
    const std::size_t minimum,
    const std::size_t maximum,
    const std::string_view punctuation) noexcept
{
    return value.size() >= minimum && value.size() <= maximum &&
        std::ranges::all_of(value, [punctuation](const char character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                punctuation.find(character) != std::string_view::npos;
        });
}

[[nodiscard]] bool isDpopProof(
    const std::string_view value) noexcept
{
    if (!isToken(value, 64U, MaximumDpopProofSize, "_-.") ||
        value.front() == '.' || value.back() == '.' ||
        std::count(value.begin(), value.end(), '.') != 2) {
        return false;
    }
    return value.find("..") == std::string_view::npos;
}

[[nodiscard]] bool isMutationContext(
    const ClientRequestContext& context) noexcept
{
    return profile::storage::isCanonicalUuid(context.requestId) &&
        isToken(context.idempotencyKey, 16U, 128U, "._:-");
}

[[nodiscard]] bool isReadContext(
    const ClientRequestContext& context) noexcept
{
    return profile::storage::isCanonicalUuid(context.requestId) &&
        context.idempotencyKey.empty();
}

[[nodiscard]] bool isEnrollmentCode(
    const std::span<const std::uint8_t> code) noexcept
{
    return code.size() >= 8U && code.size() <= 64U &&
        std::ranges::all_of(code, [](const std::uint8_t character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '-';
        });
}

[[nodiscard]] bool isPairingCode(
    const std::span<const std::uint8_t> code) noexcept
{
    return code.size() == 40U &&
        std::ranges::all_of(code, [](const std::uint8_t character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9');
        });
}

[[nodiscard]] bool isPlatform(const std::string_view value) noexcept
{
    return value == "windows" || value == "macos" || value == "linux" ||
        value == "android";
}

[[nodiscard]] bool isCanonicalDeviceNameBody(
    const std::string_view canonicalNameJson) noexcept
{
    if (canonicalNameJson.size() < 11U ||
        canonicalNameJson.size() > 512U ||
        !canonicalNameJson.starts_with("{\"name\":\"") ||
        !canonicalNameJson.ends_with("\"}") ||
        std::ranges::any_of(
            canonicalNameJson, [](const unsigned char character) {
                return character < 0x20U;
            })) {
        return false;
    }
    try {
        const auto parsed = Json::parse(
            canonicalNameJson.begin(), canonicalNameJson.end(),
            nullptr, true, false);
        return parsed.is_object() && parsed.size() == 1U &&
            parsed.contains("name") && parsed["name"].is_string();
    } catch (...) {
        return false;
    }
}

[[nodiscard]] bool isSemanticVersion(
    const std::string_view value) noexcept
{
    std::size_t componentStart = 0;
    for (std::size_t component = 0; component < 3U; ++component) {
        const std::size_t separator =
            component == 2U ? value.size() : value.find('.', componentStart);
        if (separator == std::string_view::npos ||
            separator == componentStart ||
            !std::ranges::all_of(
                value.substr(componentStart, separator - componentStart),
                [](const char character) {
                    return character >= '0' && character <= '9';
                })) {
            return false;
        }
        componentStart = separator + 1U;
    }
    return componentStart == value.size() + 1U;
}

[[nodiscard]] bool isEntityTag(
    const std::string_view value) noexcept
{
    if (value.empty()) {
        return true;
    }
    if (value.size() > MaximumEntityTagSize) {
        return false;
    }

    std::size_t openingQuote = 0U;
    if (value.starts_with("W/")) {
        openingQuote = 2U;
    }
    if (openingQuote >= value.size() ||
        value[openingQuote] != '"' || value.back() != '"' ||
        openingQuote + 1U >= value.size()) {
        return false;
    }
    const auto opaqueTag = value.substr(
        openingQuote + 1U,
        value.size() - openingQuote - 2U);
    return std::ranges::all_of(
        opaqueTag, [](const unsigned char character) {
            return character == 0x21U ||
                (character >= 0x23U && character <= 0x7eU);
        });
}

[[nodiscard]] bool isSignedMetadataEntityTag(const std::string_view value) noexcept
{
    return value.size() == 66U && value.front() == '"' && value.back() == '"' &&
        std::ranges::all_of(value.substr(1U, 64U), [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

[[nodiscard]] std::optional<std::string> signedMetadataEntityTag(
    const Json& document, const bool rawUtf8)
{
    try {
        // Locations hash the full canonical UTF-8 document, including its
        // signature. Other resources retain their existing canonical encoding.
        const auto canonical = document.dump(-1, ' ', !rawUtf8);
        std::array<unsigned char, 32> digest{};
        unsigned int length = 0;
        if (EVP_Digest(canonical.data(), canonical.size(), digest.data(), &length,
                EVP_sha256(), nullptr) != 1 || length != digest.size()) {
            return std::nullopt;
        }
        constexpr std::string_view hex = "0123456789abcdef";
        std::string tag = "\"";
        for (const auto byte : digest) {
            tag.push_back(hex[byte >> 4U]);
            tag.push_back(hex[byte & 0x0fU]);
        }
        tag.push_back('"');
        return tag;
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] bool certificateMatchesSpki(const QSslCertificate& certificate,
    const std::string_view expectedPin)
{
    const auto now = QDateTime::currentDateTimeUtc();
    if (certificate.isNull() || certificate.isBlacklisted() ||
        !certificate.effectiveDate().isValid() || !certificate.expiryDate().isValid() ||
        certificate.effectiveDate() > now || certificate.expiryDate() <= now ||
        !expectedPin.starts_with("sha256/")) {
        return false;
    }
    // Qt's RSA publicKey().toDer() can be PKCS#1 rather than SPKI. Decode the
    // certificate and serialize with i2d_PUBKEY for a stable RFC 5280 SPKI.
    const auto der = certificate.toDer();
    const auto* cursor = reinterpret_cast<const unsigned char*>(der.constData());
    const auto* end = cursor + der.size();
    std::unique_ptr<X509, decltype(&X509_free)> x509(
        d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
    if (!x509 || cursor != end) {
        return false;
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        X509_get_pubkey(x509.get()), EVP_PKEY_free);
    const int length = key ? i2d_PUBKEY(key.get(), nullptr) : 0;
    if (length <= 0 || length > 64 * 1024) {
        return false;
    }
    std::vector<unsigned char> spki(static_cast<std::size_t>(length));
    auto* output = spki.data();
    if (i2d_PUBKEY(key.get(), &output) != length) {
        return false;
    }
    std::array<unsigned char, 32> digest{};
    unsigned int digestLength = 0;
    if (EVP_Digest(spki.data(), spki.size(), digest.data(), &digestLength,
            EVP_sha256(), nullptr) != 1 || digestLength != digest.size()) {
        return false;
    }
    const auto encoded = expectedPin.substr(7U);
    const QByteArray expected = QByteArray::fromBase64(
        QByteArray(encoded.data(), static_cast<qsizetype>(encoded.size())));
    return expected.size() == static_cast<qsizetype>(digest.size()) &&
        CRYPTO_memcmp(digest.data(), expected.constData(), digest.size()) == 0;
}

[[nodiscard]] bool isSpkiOverridableCertificateError(const QSslError::SslError error) noexcept
{
    // The signed key is the trust anchor. Only CA/name errors can be replaced
    // by it; expiration, revocation, missing certificate or TLS errors cannot.
    switch (error) {
    case QSslError::UnableToGetIssuerCertificate:
    case QSslError::SelfSignedCertificate:
    case QSslError::SelfSignedCertificateInChain:
    case QSslError::UnableToGetLocalIssuerCertificate:
    case QSslError::UnableToVerifyFirstCertificate:
    case QSslError::CertificateUntrusted:
    case QSslError::HostNameMismatch:
        return true;
    default:
        return false;
    }
}

[[nodiscard]] QByteArray toByteArray(
    const std::string_view value)
{
    if (value.size() >
        static_cast<std::size_t>(
            (std::numeric_limits<qsizetype>::max)())) {
        throw std::length_error("Qt byte array input is too large");
    }
    return QByteArray(
        value.data(), static_cast<qsizetype>(value.size()));
}

[[nodiscard]] QByteArray toByteArray(
    const std::span<const std::uint8_t> value)
{
    if (value.size() >
        static_cast<std::size_t>(
            (std::numeric_limits<qsizetype>::max)())) {
        throw std::length_error("Qt byte array input is too large");
    }
    return QByteArray(
        reinterpret_cast<const char*>(value.data()),
        static_cast<qsizetype>(value.size()));
}

void appendJsonString(
    QByteArray& output,
    const std::string_view value)
{
    output.append('"');
    for (const char character : value) {
        if (character == '"' || character == '\\') {
            output.append('\\');
        }
        output.append(character);
    }
    output.append('"');
}

void appendJsonString(
    QByteArray& output,
    const std::span<const std::uint8_t> value)
{
    appendJsonString(
        output,
        std::string_view(
            reinterpret_cast<const char*>(value.data()),
            value.size()));
}

[[nodiscard]] bool hasRequiredKeys(
    const Json& object,
    const std::initializer_list<std::string_view> keys)
{
    if (!object.is_object()) {
        return false;
    }
    return std::ranges::all_of(keys, [&object](const std::string_view key) {
        return object.contains(std::string(key));
    });
}

[[nodiscard]] bool hasProblemKeys(const Json& object)
{
    if (!object.is_object()) {
        return false;
    }
    constexpr std::array<std::string_view, 5> Required{
        "type", "title", "status", "code", "request_id",
    };
    if (!std::ranges::all_of(
            Required, [&object](const std::string_view key) {
                return object.contains(std::string(key));
            })) {
        return false;
    }
    return true;
}

[[nodiscard]] std::optional<Json> parseJson(
    const QByteArray& body,
    const int maximumDepth)
{
    std::unordered_map<int, std::unordered_set<std::string>> keysByDepth;
    const auto callback = [&keysByDepth, maximumDepth](
                              const int depth,
                              const ParseEvent event,
                              Json& parsed) {
        if (depth > maximumDepth) {
            throw NestingDepthException{};
        }
        if (event == ParseEvent::object_start) {
            keysByDepth[depth + 1].clear();
        } else if (event == ParseEvent::key) {
            auto& keys = keysByDepth[depth];
            if (!keys.insert(parsed.get<std::string>()).second) {
                throw DuplicateKeyException{};
            }
        } else if (event == ParseEvent::object_end) {
            keysByDepth.erase(depth + 1);
        }
        return true;
    };

    try {
        return Json::parse(
            body.constData(),
            body.constData() + body.size(),
            callback,
            true,
            false);
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] bool readString(
    const Json& object,
    const std::string_view key,
    const std::size_t minimum,
    const std::size_t maximum,
    std::string& destination)
{
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end() || !iterator->is_string()) {
        return false;
    }
    const auto& value = iterator->get_ref<const std::string&>();
    if (value.size() < minimum || value.size() > maximum) {
        return false;
    }
    destination = value;
    return true;
}

[[nodiscard]] std::optional<std::int64_t> parseDateTime(
    const std::string_view value)
{
    if (value.size() < 20U || value.size() > 35U ||
        value[4] != '-' || value[7] != '-' || value[10] != 'T') {
        return std::nullopt;
    }
    const bool utc = value.back() == 'Z';
    const bool offset =
        value.size() >= 6U &&
        (value[value.size() - 6U] == '+' ||
            value[value.size() - 6U] == '-') &&
        value[value.size() - 3U] == ':';
    if (!utc && !offset) {
        return std::nullopt;
    }

    const QByteArray encoded = toByteArray(value);
    const QString text = QString::fromUtf8(encoded);
    if (text.toUtf8() != encoded) {
        return std::nullopt;
    }
    const QDateTime parsed =
        QDateTime::fromString(text, Qt::ISODate);
    if (!parsed.isValid()) {
        return std::nullopt;
    }
    return parsed.toSecsSinceEpoch();
}

[[nodiscard]] bool readDateTime(
    const Json& object,
    const std::string_view key,
    std::int64_t& destination)
{
    std::string encoded;
    if (!readString(object, key, 20U, 35U, encoded)) {
        return false;
    }
    const auto parsed = parseDateTime(encoded);
    if (!parsed) {
        return false;
    }
    destination = *parsed;
    return true;
}

[[nodiscard]] bool takeSecret(
    Json& object,
    const std::string_view key,
    const std::size_t minimum,
    const std::size_t maximum,
    profile::SecretBytes& destination)
{
    auto iterator = object.find(std::string(key));
    if (iterator == object.end() || !iterator->is_string()) {
        return false;
    }
    auto& value = iterator->get_ref<std::string&>();
    if (!isVisibleAscii(value, minimum, maximum)) {
        return false;
    }
    std::vector<std::uint8_t> bytes(
        reinterpret_cast<const std::uint8_t*>(value.data()),
        reinterpret_cast<const std::uint8_t*>(
            value.data() + value.size()));
    std::fill(value.begin(), value.end(), '\0');
    value.clear();
    destination = profile::SecretBytes(std::move(bytes));
    return true;
}

void wipeKnownSecrets(Json& object) noexcept
{
    if (!object.is_object()) {
        return;
    }
    for (const std::string_view key :
         {"access_token", "refresh_credential"}) {
        auto iterator = object.find(std::string(key));
        if (iterator != object.end() && iterator->is_string()) {
            auto& value = iterator->get_ref<std::string&>();
            std::fill(value.begin(), value.end(), '\0');
            value.clear();
        }
    }
}

class JsonSecretGuard final {
public:
    explicit JsonSecretGuard(Json& object) noexcept
        : object_(object)
    {
    }

    ~JsonSecretGuard()
    {
        wipeKnownSecrets(object_);
    }

private:
    Json& object_;
};

[[nodiscard]] std::optional<SessionTokens> parseSessionTokens(
    Json& document,
    const bool requireSessionKeys)
{
    if ((requireSessionKeys &&
            !hasRequiredKeys(
                document,
                {
                    "token_type",
                    "access_token",
                    "access_expires_at",
                    "refresh_credential",
                    "refresh_family_id",
                })) ||
        !document.is_object()) {
        return std::nullopt;
    }

    const auto tokenType = document.find("token_type");
    if (tokenType == document.end() || !tokenType->is_string() ||
        tokenType->get_ref<const std::string&>() != "DPoP") {
        return std::nullopt;
    }

    SessionTokens session;
    session.localAccessLeaseSeconds = ClientApiUncertainAccessLeaseSeconds;
    if (!takeSecret(
            document,
            "access_token",
            MinimumSecretSize,
            MaximumAccessTokenSize,
            session.accessToken) ||
        !readDateTime(
            document,
            "access_expires_at",
            session.accessExpiresAtUnixSeconds) ||
        !takeSecret(
            document,
            "refresh_credential",
            MinimumSecretSize,
            MaximumRefreshCredentialSize,
            session.refreshCredential) ||
        !readString(
            document,
            "refresh_family_id",
            36U,
            36U,
            session.refreshFamilyId) ||
        !profile::storage::isCanonicalUuid(
            session.refreshFamilyId)) {
        return std::nullopt;
    }
    return session;
}

[[nodiscard]] QByteArray normalizedContentType(
    const QByteArray& contentType)
{
    return contentType.split(';').front().trimmed().toLower();
}

[[nodiscard]] bool isLoopbackHost(const QString& host)
{
    if (host.compare(
            QStringLiteral("localhost"),
            Qt::CaseInsensitive) == 0) {
        return true;
    }
    QHostAddress address;
    return address.setAddress(host) && address.isLoopback();
}

[[nodiscard]] ClientApiError mapProblemCode(
    const std::string_view code,
    const int status) noexcept
{
    if (code == "local_network_premium_required" && status == 403) return ClientApiError::LocalNetworkPremiumRequired;
    if ((code == "invalid_local_network_invite" || code == "local_network_invite_unavailable" || code == "wrong_local_network_audience") &&
        (status == 400 || status == 403 || status == 404 || status == 409 || status == 410)) return ClientApiError::LocalNetworkInviteInvalid;
    if (code == "invalid_local_network_name" && status == 400) return ClientApiError::InvalidRequest;
    if (code == "local_network_owner_required" && status == 403) return ClientApiError::LocalNetworkOwnerRequired;
    if (code == "local_network_owner_must_close" && status == 409) return ClientApiError::LocalNetworkOwnerMustClose;
    if (code == "local_network_membership_exists" && status == 409) return ClientApiError::LocalNetworkMembershipExists;
    if ((code == "local_network_full" || code == "local_network_member_limit") && status == 409) return ClientApiError::LocalNetworkFull;
    if (code == "local_network_owned_room_limit" && status == 409) return ClientApiError::LocalNetworkOwnedRoomLimit;
    if (code == "local_network_saved_membership_limit" && status == 409) return ClientApiError::LocalNetworkSavedMembershipLimit;
    if (code == "local_network_route_limit" && status == 409) return ClientApiError::LocalNetworkRouteLimit;
    if (code == "local_network_unavailable" && status == 503) return ClientApiError::CapabilityUnavailable;
    if ((code == "invalid_request" || code == "invalid_diagnostics" ||
            code == "invalid_idempotency_key") && status == 400) {
        return ClientApiError::InvalidRequest;
    }
    // The service names its 401s after the credential it refused. An access
    // token or a proof is only this session's: a new session fixes it. A
    // refresh credential the service no longer knows means the device itself
    // was signed out there (the key moved, was reissued or the device was
    // revoked) - no retry can bring it back, only a new activation.
    if (status == 401 &&
        (code == "unauthorized" || code == "invalid_access_token" ||
         code == "invalid_access_key")) {
        return ClientApiError::Unauthorized;
    }
    if (status == 401 && code == "invalid_dpop_proof") return ClientApiError::InvalidDpopProof;
    if (status == 404 && code == "profile_not_found") return ClientApiError::ProfileNotFound;
    if (status == 409 && code == "exit_unavailable") return ClientApiError::ExitUnavailable;
    if (status == 409 && code == "profile_mismatch") return ClientApiError::ProfileMismatch;
    if (status == 400 && code == "invalid_device_key") return ClientApiError::InvalidDeviceKey;
    if (status == 409 && code == "stale_operation") return ClientApiError::StaleOperation;
    if (status == 403 || status == 409 || status == 503) {
        if (code == "subscription_inactive") return ClientApiError::SubscriptionInactive;
        if (code == "plan_quota_exhausted") return ClientApiError::PlanQuotaExhausted;
        if (code == "no_routes") return ClientApiError::NoRoutes;
    }
    if (status == 401 &&
        (code == "replay_rejected" || code == "dpop_replay")) {
        return ClientApiError::ReplayRejected;
    }
    if (status == 401 &&
        (code == "invalid_refresh_credential" ||
         code == "refresh_reuse_detected")) {
        return ClientApiError::Revoked;
    }
    if (status == 409 && code == "device_inactive") {
        return ClientApiError::Revoked;
    }
    // The three names the service uses for "the record this request answers is
    // gone". They mean the same thing to this side and always will: the
    // enrolment cannot be completed and retrying earns the same reply.
    //
    // Listed explicitly rather than folded into one because getting this wrong
    // is silent - an unrecognised code falls through to InvalidResponse, which
    // reads as a service this build does not understand and leaves the device
    // waiting out a retry window for an answer it has already been given.
    if ((status == 409 && code == "challenge_consumed") || (status == 410 &&
        (code == "enrollment_expired" || code == "challenge_expired" ||
         code == "challenge_unavailable" ||
         code == "pairing_unavailable"))) {
        return ClientApiError::EnrollmentExpired;
    }
    if ((code == "revoked" || code == "profile_revoked") &&
        (status == 401 || status == 410)) {
        return ClientApiError::Revoked;
    }
    if ((code == "conflict" || code == "idempotency_conflict" ||
            code == "self_revoke_requires_delete") && status == 409) {
        return ClientApiError::Conflict;
    }
    if (((code == "request_in_progress" || code == "challenge_completion_in_progress") && status == 409) ||
        (code == "profile_renewal_pending" && status == 503)) {
        return ClientApiError::RequestInProgress;
    }
    if (code == "access_key_bound" && status == 409) {
        return ClientApiError::AccessKeyBound;
    }
    if (code == "device_limit_reached" && status == 409) return ClientApiError::DeviceLimitReached;
    if (code == "client_upgrade_required" && status == 426) return ClientApiError::UpgradeRequired;
    if ((code == "clock_skew" || code == "client_clock_skew") && (status == 400 || status == 401))
        return ClientApiError::ClockSkew;
    if ((code == "rate_limited" || code == "diagnostics_daily_limit") && status == 429) {
        return ClientApiError::RateLimited;
    }
    if (status == 503 && (code == "recovery_required" || code == "provisioning_recovery_required" ||
        code == "provisioning_pending" || code == "provisioning_unavailable")) {
        return ClientApiError::ProvisioningFailed;
    }
    if (status >= 500 && status <= 599) {
        return ClientApiError::ServerUnavailable;
    }
    return ClientApiError::InvalidResponse;
}

[[nodiscard]] bool isEntryControlCode(const std::string_view value)
{
    return value.size() >= 2U && value.size() <= 16U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') || character == '_';
        });
}

// A gateway the app may talk to in the clear: a private IPv4 address inside
// the tunnel, never loopback, link-local or anything routable.
[[nodiscard]] bool isEntryControlGateway(const std::string& text)
{
    const QHostAddress address(QString::fromStdString(text));
    if (address.protocol() != QAbstractSocket::IPv4Protocol ||
        address.toString().toStdString() != text) {
        return false;
    }
    const auto value = address.toIPv4Address();
    return (value >> 24U) == 10U || (value >> 20U) == ((172U << 4U) | 1U) ||
        (value >> 16U) == ((192U << 8U) | 168U);
}

[[nodiscard]] bool readExitLabel(const Json& item, std::string& label)
{
    if (!readString(item, "label", 1U, 256U, label)) return false;
    // Both exit services limit Unicode code points, including supplementary characters.
    const auto points = QString::fromStdString(label).toUcs4();
    return points.size() <= 64 && std::ranges::none_of(points, [](const char32_t point) {
        return point < 0x20U || point == 0x7FU;
    });
}

// The entry service's answer: {schema 1, source "entry", entry, current,
// options[{code, label, region}]}. Strict, as for the Client API's exits.
[[nodiscard]] std::optional<DeviceExits> entryControlExitsFromJson(const Json& document)
{
    if (!document.is_object() || document.size() != 5U ||
        !hasRequiredKeys(document, {"schema", "source", "entry", "current", "options"})) {
        return std::nullopt;
    }
    const auto schema = document.find("schema");
    std::string source;
    std::string entry;
    DeviceExits exits{.available = true, .fromEntry = true};
    const auto& options = document["options"];
    if (!schema->is_number_unsigned() || schema->get<std::uint64_t>() != 1U ||
        !readString(document, "source", 5U, 5U, source) || source != "entry" ||
        !readString(document, "entry", 2U, 16U, entry) || !isEntryControlCode(entry) ||
        !readString(document, "current", 0U, 16U, exits.current) ||
        (!exits.current.empty() && !isEntryControlCode(exits.current)) ||
        !options.is_array() || options.empty() || options.size() > 16U) {
        return std::nullopt;
    }
    for (const auto& item : options) {
        ExitOption option;
        if (!item.is_object() || item.size() != 3U ||
            !hasRequiredKeys(item, {"code", "label", "region"}) ||
            !readString(item, "code", 2U, 16U, option.code) || !isEntryControlCode(option.code) ||
            !readString(item, "region", 2U, 2U, option.region) ||
            !std::ranges::all_of(option.region, [](const char c) { return c >= 'a' && c <= 'z'; }) ||
            !readExitLabel(item, option.label) ||
            std::ranges::any_of(exits.options, [&](const ExitOption& seen) { return seen.code == option.code; })) {
            return std::nullopt;
        }
        exits.options.push_back(std::move(option));
    }
    if (!exits.current.empty() && std::ranges::none_of(exits.options,
            [&](const ExitOption& option) { return option.code == exits.current; })) {
        return std::nullopt;
    }
    return exits;
}

} // namespace

std::optional<EntryControlDiscovery> parseEntryControlDiscovery(const QByteArray& json)
{
    if (json.isEmpty() || json.size() > 8192) {
        return std::nullopt;
    }
    const auto document = parseJson(json, 4);
    if (!document || !document->is_object() || document->size() != 3U ||
        !hasRequiredKeys(*document, {"schema", "port", "entries"})) {
        return std::nullopt;
    }
    const auto& schema = (*document)["schema"];
    const auto& port = (*document)["port"];
    const auto& entries = (*document)["entries"];
    if (!schema.is_number_unsigned() || schema.get<std::uint64_t>() != 1U ||
        !port.is_number_unsigned() || port.get<std::uint64_t>() < 1024U ||
        port.get<std::uint64_t>() > 65535U || !entries.is_array() || entries.size() > 32U) {
        return std::nullopt;
    }
    EntryControlDiscovery discovery{
        .available = true, .port = static_cast<std::uint16_t>(port.get<std::uint64_t>())};
    for (const auto& item : entries) {
        EntryControlEndpoint endpoint;
        if (!item.is_object() || item.size() != 2U ||
            !hasRequiredKeys(item, {"entry", "addresses"}) ||
            !readString(item, "entry", 2U, 16U, endpoint.entry) || !isEntryControlCode(endpoint.entry)) {
            return std::nullopt;
        }
        const auto& addresses = item["addresses"];
        if (!addresses.is_array() || addresses.empty() || addresses.size() > 8U) {
            return std::nullopt;
        }
        for (const auto& address : addresses) {
            if (!address.is_string() || !isEntryControlGateway(address.get<std::string>())) {
                return std::nullopt;
            }
            endpoint.addresses.push_back(address.get<std::string>());
        }
        discovery.entries.push_back(std::move(endpoint));
    }
    return discovery;
}

QByteArray serializeEntryControlDiscovery(const EntryControlDiscovery& discovery)
{
    Json entries = Json::array();
    for (const auto& endpoint : discovery.entries) {
        entries.push_back({{"entry", endpoint.entry}, {"addresses", endpoint.addresses}});
    }
    const Json document{{"schema", 1}, {"port", discovery.port}, {"entries", std::move(entries)}};
    return QByteArray::fromStdString(document.dump());
}

std::vector<std::string> entryControlAddressesFor(
    const EntryControlDiscovery& discovery,
    const std::vector<std::string>& tunnelSourceAddresses)
{
    std::vector<std::string> result;
    for (const auto& endpoint : discovery.entries) {
        for (const auto& gateway : endpoint.addresses) {
            const QHostAddress gatewayAddress(QString::fromStdString(gateway));
            const bool sameNetwork = std::ranges::any_of(tunnelSourceAddresses, [&](const std::string& text) {
                const QHostAddress source(QString::fromStdString(text));
                return source.protocol() == QAbstractSocket::IPv4Protocol &&
                    gatewayAddress.protocol() == QAbstractSocket::IPv4Protocol &&
                    (source.toIPv4Address() >> 8U) == (gatewayAddress.toIPv4Address() >> 8U) &&
                    source != gatewayAddress;
            });
            if (sameNetwork && std::ranges::find(result, gateway) == result.end()) {
                result.push_back(gateway);
            }
        }
    }
    return result;
}

class QtNetworkClientApi::Impl final {
public:
    void setOperationControl(ClientApiRequestControl control)
    { operationControl_ = std::move(control); }

    explicit Impl(QtNetworkClientApiConfiguration configuration)
        : configuration_(std::move(configuration))
        , compiledTrustMode_(configuration_.trustMode)
        , compiledCaPem_(configuration_.trustedCaPem)
        , compiledLeafPin_(configuration_.leafCertificateSha256)
        , compiledSpkiPin_(configuration_.spkiSha256)
    {
        validateConfiguration();
        manager_.setCookieJar(new RejectingCookieJar(&manager_));
        manager_.setRedirectPolicy(
            QNetworkRequest::ManualRedirectPolicy);
        manager_.setStrictTransportSecurityEnabled(true);
        // The precise absolute timer in performOnce owns the operation budget.
        // Qt's separate inactivity timer is coarse and can abort before it.
        manager_.setTransferTimeout(std::chrono::milliseconds::zero());
    }

    template <typename Request>
    [[nodiscard]] auto diagnosed(const ApiOperation operation, Request&& request)
    {
        // The trace owns only numeric state. Its scope includes prevalidation,
        // HTTP I/O, strict response parsing and typed problem-code mapping.
        ApiRequestTrace trace(activeTrace_, operation,
            tunnelRouteRequired_, tunnelRoute_.has_value());
        auto result = std::forward<Request>(request)();
        trace.outcome(result.error, result.succeeded());
        return result;
    }

    [[nodiscard]] ClientApiResult<bool> probeOrigin(const ClientRequestContext& context)
    {
        if (!isReadContext(context)) return {.error = ClientApiError::InvalidRequest};
        const ClientApiRequestControl probeControl{
            .deadline = std::chrono::steady_clock::now() + ClientApiOriginProbeBudget};
        auto response = perform("GET", "/healthz", context, {}, {}, {}, {}, "application/json", {}, false, 4096U, probeControl);
        if (response.error != ClientApiError::None) return {.error = response.error, .retryAfter = response.retryAfter};
        // Some compatible operators do not publish this optional route. A
        // TLS-authenticated 4xx proves the door is reachable; only the real
        // enrollment request may decide whether a key/device is accepted.
        if (response.status >= 400 && response.status <= 499) return {.value = true};
        if (response.status != 200) return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        return {.value = true};
    }

    [[nodiscard]] ClientApiResult<CatalogFetchResponse>
    fetchCatalog(const ClientRequestContext& context)
    {
        if (!isReadContext(context)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        auto response = perform(
            "GET",
            "/v1/catalog",
            context,
            {},
            {},
            {},
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) !=
                "application/json" ||
            response.body.isEmpty()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {
            .value =
                CatalogFetchResponse{
                    .signedCatalog = response.body.toStdString(),
                },
        };
    }

    [[nodiscard]] ClientApiResult<EnrollmentChallenge>
    createEnrollmentChallenge(
        const ClientRequestContext& context,
        const EnrollmentChallengeRequest& request)
    {
        const bool presentsCode = !request.enrollmentCode.empty();
        const bool presentsAccessKey = !request.accessKeyId.empty();
        if (!isMutationContext(context) ||
            presentsCode == presentsAccessKey ||
            (presentsCode && !isEnrollmentCode(request.enrollmentCode)) ||
            (presentsAccessKey &&
             (!isValidAccessKeyId(request.accessKeyId) ||
              !isDpopProof(request.accessKeyProof))) ||
            !std::ranges::any_of(
                request.signingPublicKey,
                [](const std::uint8_t value) { return value != 0U; }) ||
            !std::ranges::any_of(
                request.encryptionPublicKey,
                [](const std::uint8_t value) { return value != 0U; }) ||
            !isToken(
                request.encryptionKeyId,
                16U,
                MaximumKeyIdSize,
                "._-") ||
            !isPlatform(request.platform) ||
            !isSemanticVersion(request.appVersion)) {
            return {.error = ClientApiError::InvalidRequest};
        }

        SensitiveByteArray body;
        try {
            const std::string signingKey =
                base64UrlEncode(request.signingPublicKey);
            const std::string encryptionKey =
                base64UrlEncode(request.encryptionPublicKey);
            body.bytes().reserve(512);
            if (presentsCode) {
                body.bytes().append("{\"enrollment_code\":");
                appendJsonString(body.bytes(), request.enrollmentCode);
            } else {
                body.bytes().append("{\"access_key_id\":");
                appendJsonString(body.bytes(), request.accessKeyId);
            }
            body.bytes().append(
                ",\"device_signing_jwk\":{\"kty\":\"OKP\","
                "\"crv\":\"Ed25519\",\"x\":");
            appendJsonString(body.bytes(), signingKey);
            body.bytes().append(
                "},\"device_encryption_public_key\":");
            appendJsonString(body.bytes(), encryptionKey);
            body.bytes().append(",\"encryption_key_id\":");
            appendJsonString(body.bytes(), request.encryptionKeyId);
            body.bytes().append(",\"platform\":");
            appendJsonString(body.bytes(), request.platform);
            body.bytes().append(",\"app_version\":");
            appendJsonString(body.bytes(), request.appVersion);
            body.bytes().append('}');
        } catch (...) {
            return {.error = ClientApiError::InvalidRequest};
        }

        auto response = perform(
            "POST",
            "/v1/enrollment/challenge",
            context,
            body.bytes(),
            request.accessKeyProof,
            {},
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) !=
            "application/json") {
            return {.error = ClientApiError::InvalidResponse};
        }

        auto document =
            parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document ||
            !hasRequiredKeys(
                *document,
                {
                    "challenge_id",
                    "nonce",
                    "expires_at",
                    "server_time",
                })) {
            return {.error = ClientApiError::InvalidResponse};
        }
        EnrollmentChallenge challenge;
        if (!readString(
                *document,
                "challenge_id",
                36U,
                36U,
                challenge.challengeId) ||
            !profile::storage::isCanonicalUuid(
                challenge.challengeId) ||
            !readString(
                *document,
                "nonce",
                22U,
                MaximumNonceSize,
                challenge.nonce) ||
            !isToken(challenge.nonce, 22U, MaximumNonceSize, "_-") ||
            !readDateTime(
                *document,
                "expires_at",
                challenge.expiresAtUnixSeconds) ||
            !readDateTime(
                *document,
                "server_time",
                challenge.serverTimeUnixSeconds)) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = std::move(challenge)};
    }

    [[nodiscard]] ClientApiResult<EnrollmentCompletion>
    completeEnrollment(
        const ClientRequestContext& context,
        const std::string_view challengeId,
        const std::string_view dpopProof)
    {
        if (!isMutationContext(context) ||
            !profile::storage::isCanonicalUuid(challengeId) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }

        SensitiveByteArray body;
        body.bytes().append("{\"challenge_id\":");
        appendJsonString(body.bytes(), challengeId);
        body.bytes().append('}');

        auto response = perform(
            "POST",
            "/v1/enrollment/complete",
            context,
            body.bytes(),
            dpopProof,
            {},
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) !=
            "application/json") {
            return {.error = ClientApiError::InvalidResponse};
        }

        auto document =
            parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document) {
            return {.error = ClientApiError::InvalidResponse};
        }
        JsonSecretGuard secretGuard(*document);
        if (!hasRequiredKeys(
                *document,
                {
                    "token_type",
                    "access_token",
                    "access_expires_at",
                    "refresh_credential",
                    "refresh_family_id",
                    "device_id",
                    "profile_id",
                    "encryption_key_id",
                    "signed_manifest",
                })) {
            return {.error = ClientApiError::InvalidResponse};
        }

        auto session = parseSessionTokens(*document, false);
        if (session) session->serverTimeUnixSeconds = response.serverTimeUnixSeconds;
        EnrollmentCompletion completion;
        if (!session ||
            !readString(
                *document,
                "device_id",
                36U,
                36U,
                completion.deviceId) ||
            !profile::storage::isCanonicalUuid(
                completion.deviceId) ||
            !readString(
                *document,
                "profile_id",
                36U,
                36U,
                completion.profileId) ||
            !profile::storage::isCanonicalUuid(
                completion.profileId) ||
            !readString(
                *document,
                "encryption_key_id",
                16U,
                MaximumKeyIdSize,
                completion.encryptionKeyId) ||
            !isToken(
                completion.encryptionKeyId,
                16U,
                MaximumKeyIdSize,
                "._-")) {
            return {.error = ClientApiError::InvalidResponse};
        }
        const auto manifest = document->find("signed_manifest");
        if (manifest == document->end() || !manifest->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        try {
            completion.signedManifest = manifest->dump(
                -1, ' ', false, Json::error_handler_t::strict);
        } catch (...) {
            return {.error = ClientApiError::InvalidResponse};
        }
        if (completion.signedManifest.empty() ||
            completion.signedManifest.size() >
                configuration_.maximumResponseBytes) {
            return {.error = ClientApiError::InvalidResponse};
        }
        completion.session = std::move(*session);
        return {.value = std::move(completion)};
    }

    [[nodiscard]] ClientApiResult<SessionTokens> refreshSession(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> refreshCredential,
        const std::string_view dpopProof)
    {
        if (!isMutationContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(
                refreshCredential,
                MinimumSecretSize,
                MaximumRefreshCredentialSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }

        SensitiveByteArray body;
        body.bytes().append("{\"device_id\":");
        appendJsonString(body.bytes(), deviceId);
        body.bytes().append(",\"refresh_credential\":");
        appendJsonString(body.bytes(), refreshCredential);
        body.bytes().append('}');

        auto response = perform(
            "POST",
            "/v1/session/refresh",
            context,
            body.bytes(),
            dpopProof,
            {},
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) !=
            "application/json") {
            return {.error = ClientApiError::InvalidResponse};
        }

        auto document =
            parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document) {
            return {.error = ClientApiError::InvalidResponse};
        }
        JsonSecretGuard secretGuard(*document);
        auto session = parseSessionTokens(*document, true);
        if (session) session->serverTimeUnixSeconds = response.serverTimeUnixSeconds;
        if (!session) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = std::move(*session)};
    }

    [[nodiscard]] ClientApiResult<ProfileFetchResponse> fetchProfile(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof,
        const std::string_view etag)
    {
        if (!isReadContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(
                accessToken,
                MinimumSecretSize,
                MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof) ||
            !isEntityTag(etag) ||
            (context.requiredProfileVersion &&
                (*context.requiredProfileVersion == 0U || etag.empty()))) {
            return {.error = ClientApiError::InvalidRequest};
        }

        auto response = perform(
            "GET",
            "/v1/profile",
            context,
            {},
            dpopProof,
            accessToken,
            etag,
            "application/vnd.devour.profile+json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status == 304) {
            if (!response.body.isEmpty() ||
                (!response.entityTag.isEmpty() &&
                    !isEntityTag(
                        std::string_view(
                            response.entityTag.constData(),
                            static_cast<std::size_t>(
                                response.entityTag.size()))))) {
                return {.error = ClientApiError::InvalidResponse};
            }
            return {
                .value =
                    ProfileFetchResponse{
                        .status = ProfileFetchStatus::NotModified,
                        .etag = response.entityTag.toStdString(),
                    },
            };
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) !=
                "application/vnd.devour.profile+json" ||
            response.body.isEmpty() ||
            response.entityTag.isEmpty()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        const std::string entityTag = response.entityTag.toStdString();
        if (!isEntityTag(entityTag)) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {
            .value =
                ProfileFetchResponse{
                    .status = ProfileFetchStatus::Modified,
                    .etag = entityTag,
                    .signedManifest = response.body.toStdString(),
                },
        };
    }

    [[nodiscard]] ClientApiResult<SignedResourceResponse> fetchSignedResource(
        const ClientRequestContext& context, const ClientSignedResource resource,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof, const std::string_view etag,
        const std::string_view locale)
    {
        const auto path = clientSignedResourcePath(resource);
        if (path.empty() || !isReadContext(context) ||
            context.requiredProfileVersion.has_value() ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof) ||
            (!etag.empty() && !isSignedMetadataEntityTag(etag)) ||
            (resource == ClientSignedResource::Notices && locale != "ru" && locale != "en" &&
                locale != "zh" && locale != "fr" && locale != "de")) {
            return {.error = ClientApiError::InvalidRequest};
        }
        const auto maximumDocumentBytes =
            resource == ClientSignedResource::Notices ? 768U * 1024U
            : resource == ClientSignedResource::Devices ? 256U * 1024U
            : resource == ClientSignedResource::Locations ? 16384U
            : 64U * 1024U;
        auto response = perform("GET", path, context, {}, dpopProof,
            accessToken, etag, "application/json",
            resource == ClientSignedResource::Notices ? locale : std::string_view{},
            resource == ClientSignedResource::Subscription, maximumDocumentBytes);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status == 404) {
            return {.value = SignedResourceResponse{}};
        }
        const auto receivedTag = response.entityTag.toStdString();
        if (response.status == 304) {
            if (etag.empty() || !isSignedMetadataEntityTag(receivedTag) ||
                receivedTag != etag || !response.body.isEmpty() ||
                (response.declaredBodyLength && *response.declaredBodyLength != 0U)) {
                return {.error = ClientApiError::InvalidResponse};
            }
            return {.value = SignedResourceResponse{.available = true,
                .status = ProfileFetchStatus::NotModified, .etag = receivedTag}};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        const auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        const auto computedTag = document
            ? signedMetadataEntityTag(*document, resource == ClientSignedResource::Locations)
            : std::nullopt;
        if (normalizedContentType(response.contentType) != "application/json" ||
            response.body.isEmpty() || !isSignedMetadataEntityTag(receivedTag) ||
            !computedTag || *computedTag != receivedTag) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = SignedResourceResponse{.available = true,
            .status = ProfileFetchStatus::Modified, .etag = receivedTag,
            .document = response.body.toStdString()}};
    }

    [[nodiscard]] ClientApiResult<DiagnosticsSubmitResponse> submitDiagnostics(
        const ClientRequestContext& context, const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken, const std::string_view dpopProof,
        const std::string_view canonicalPackage, const ClientApiRequestControl& control)
    {
        if (control.stopToken.stop_requested()) {
            return {.error = ClientApiError::Cancelled};
        }
        if (control.deadline && std::chrono::steady_clock::now() >= *control.deadline) {
            return {.error = ClientApiError::RequestTimeout};
        }
        if (!isMutationContext(context) || context.requiredProfileVersion.has_value() ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof) ||
            canonicalPackage.size() > configuration_.maximumRequestBytes ||
            !isValidDiagnosticsSubmission(canonicalPackage, context.idempotencyKey)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        SensitiveByteArray body(toByteArray(canonicalPackage));
        auto response = perform("POST", "/v1/diagnostics", context, body.bytes(), dpopProof,
            accessToken, {}, "application/json", {}, false, 32768U, control);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status == 404) {
            return {.value = DiagnosticsSubmitResponse{}};
        }
        if (response.status != 201) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        const auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        if (normalizedContentType(response.contentType) != "application/json" ||
            response.body.isEmpty() || !document || !document->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        if (control.stopToken.stop_requested()) {
            return {.error = ClientApiError::Cancelled};
        }
        if (control.deadline && std::chrono::steady_clock::now() >= *control.deadline) {
            return {.error = ClientApiError::RequestTimeout};
        }
        return {.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = response.body.toStdString()}};
    }

    [[nodiscard]] ClientApiResult<SignedResourceResponse> renameAccountDevice(
        const ClientRequestContext& context,
        const std::string_view targetId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof,
        const std::string_view canonicalNameJson)
    {
        if (!isMutationContext(context) ||
            context.requiredProfileVersion.has_value() ||
            !profile::storage::isCanonicalUuid(targetId) ||
            !isVisibleAscii(accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof) ||
            !isCanonicalDeviceNameBody(canonicalNameJson) ||
            canonicalNameJson.size() > configuration_.maximumRequestBytes) {
            return {.error = ClientApiError::InvalidRequest};
        }
        const std::string path = "/v1/devices/" + std::string(targetId);
        auto response = perform("PATCH", path, context, toByteArray(canonicalNameJson),
            dpopProof, accessToken, {}, "application/json", {}, false, 256U * 1024U);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        const auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        if (normalizedContentType(response.contentType) != "application/json" ||
            response.body.isEmpty() || !document || !document->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = SignedResourceResponse{.available = true,
            .status = ProfileFetchStatus::Modified,
            .etag = response.entityTag.toStdString(),
            .document = response.body.toStdString()}};
    }

    [[nodiscard]] ClientApiResult<SignedResourceResponse> revokeAccountDevice(
        const ClientRequestContext& context,
        const std::string_view targetId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof)
    {
        if (!isMutationContext(context) ||
            context.requiredProfileVersion.has_value() ||
            !profile::storage::isCanonicalUuid(targetId) ||
            !isVisibleAscii(accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        const std::string path =
            "/v1/devices/" + std::string(targetId) + "/revoke";
        auto response = perform("POST", path, context, QByteArray("{}"),
            dpopProof, accessToken, {}, "application/json", {}, false, 32U * 1024U);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 202) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        const auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        if (normalizedContentType(response.contentType) != "application/json" ||
            response.body.isEmpty() || !document || !document->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = SignedResourceResponse{.available = true,
            .status = ProfileFetchStatus::Modified,
            .etag = response.entityTag.toStdString(),
            .document = response.body.toStdString()}};
    }

    [[nodiscard]] ClientApiResult<PairingClaimResponse> claimPairing(
        const ClientRequestContext& context,
        const PairingClaimRequest& request,
        const std::string_view dpopProof)
    {
        if (!isMutationContext(context) ||
            context.requiredProfileVersion.has_value() ||
            !isPairingCode(request.code) ||
            !std::ranges::any_of(request.signingPublicKey,
                [](const std::uint8_t value) { return value != 0U; }) ||
            !std::ranges::any_of(request.encryptionPublicKey,
                [](const std::uint8_t value) { return value != 0U; }) ||
            !isToken(request.encryptionKeyId, 16U, MaximumKeyIdSize, "._-") ||
            !isPlatform(request.platform) ||
            !isSemanticVersion(request.appVersion) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        SensitiveByteArray body;
        try {
            body.bytes().append("{\"app_version\":");
            appendJsonString(body.bytes(), request.appVersion);
            body.bytes().append(",\"code\":");
            appendJsonString(body.bytes(), request.code);
            body.bytes().append(",\"device_encryption_public_key\":");
            appendJsonString(body.bytes(), base64UrlEncode(request.encryptionPublicKey));
            body.bytes().append(",\"device_signing_jwk\":{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":");
            appendJsonString(body.bytes(), base64UrlEncode(request.signingPublicKey));
            body.bytes().append("},\"encryption_key_id\":");
            appendJsonString(body.bytes(), request.encryptionKeyId);
            body.bytes().append(",\"platform\":");
            appendJsonString(body.bytes(), request.platform);
            body.bytes().append('}');
        } catch (...) {
            return {.error = ClientApiError::InvalidRequest};
        }
        auto response = perform("POST", "/v1/pairing/claim", context,
            body.bytes(), dpopProof, {}, {}, "application/json", {}, false, 32U * 1024U);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        const auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        if (normalizedContentType(response.contentType) != "application/json" ||
            response.body.isEmpty() || !document || !document->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = PairingClaimResponse{.signedReceipt = response.body.toStdString()}};
    }

    [[nodiscard]] ClientApiResult<PairingStatusResponse> fetchPairingStatus(
        const ClientRequestContext& context,
        const std::string_view pairingId,
        const std::string_view dpopProof,
        const std::string_view etag)
    {
        if (!isReadContext(context) ||
            !profile::storage::isCanonicalUuid(pairingId) ||
            !isDpopProof(dpopProof) ||
            !isEntityTag(etag)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        const std::string path = "/v1/pairing/" + std::string(pairingId);
        auto response = perform("GET", path, context, {}, dpopProof, {}, etag,
            "application/json", {}, false, 32U * 1024U);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status == 304) {
            if (etag.empty() || !response.body.isEmpty()) {
                return {.error = ClientApiError::InvalidResponse};
            }
            return {.value = PairingStatusResponse{
                .status = ProfileFetchStatus::NotModified,
                .etag = response.entityTag.toStdString()}};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        const auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        if (normalizedContentType(response.contentType) != "application/json" ||
            response.body.isEmpty() || !document || !document->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = PairingStatusResponse{
            .status = ProfileFetchStatus::Modified,
            .etag = response.entityTag.toStdString(),
            .signedReceipt = response.body.toStdString()}};
    }

    [[nodiscard]] ClientApiResult<PairingCompletion> completePairing(
        const ClientRequestContext& context,
        const std::string_view pairingId,
        const std::string_view dpopProof)
    {
        if (!isMutationContext(context) ||
            context.requiredProfileVersion.has_value() ||
            !profile::storage::isCanonicalUuid(pairingId) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        const std::string path =
            "/v1/pairing/" + std::string(pairingId) + "/complete";
        auto response = perform("POST", path, context, QByteArray("{}"),
            dpopProof, {}, {}, "application/json", {}, false, 1024U * 1024U);
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) != "application/json") {
            return {.error = ClientApiError::InvalidResponse};
        }
        auto document = parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document) {
            return {.error = ClientApiError::InvalidResponse};
        }
        JsonSecretGuard secretGuard(*document);
        if (!hasRequiredKeys(*document, {
                "token_type", "access_token", "access_expires_at",
                "refresh_credential", "refresh_family_id", "device_id",
                "profile_id", "encryption_key_id", "signed_manifest",
                "pairing_receipt"})) {
            return {.error = ClientApiError::InvalidResponse};
        }
        auto session = parseSessionTokens(*document, false);
        if (session) session->serverTimeUnixSeconds = response.serverTimeUnixSeconds;
        PairingCompletion completion;
        if (!session ||
            !readString(*document, "device_id", 36U, 36U,
                completion.enrollment.deviceId) ||
            !profile::storage::isCanonicalUuid(completion.enrollment.deviceId) ||
            !readString(*document, "profile_id", 36U, 36U,
                completion.enrollment.profileId) ||
            !profile::storage::isCanonicalUuid(completion.enrollment.profileId) ||
            !readString(*document, "encryption_key_id", 16U, MaximumKeyIdSize,
                completion.enrollment.encryptionKeyId) ||
            !isToken(completion.enrollment.encryptionKeyId, 16U, MaximumKeyIdSize, "._-")) {
            return {.error = ClientApiError::InvalidResponse};
        }
        const auto manifest = document->find("signed_manifest");
        const auto receipt = document->find("pairing_receipt");
        if (manifest == document->end() || !manifest->is_object() ||
            receipt == document->end() || !receipt->is_object()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        try {
            completion.enrollment.signedManifest =
                manifest->dump(-1, ' ', false, Json::error_handler_t::strict);
            completion.pairingReceipt =
                receipt->dump(-1, ' ', false, Json::error_handler_t::strict);
        } catch (...) {
            return {.error = ClientApiError::InvalidResponse};
        }
        if (completion.enrollment.signedManifest.empty() ||
            completion.pairingReceipt.empty() ||
            completion.enrollment.signedManifest.size() >
                configuration_.maximumResponseBytes ||
            completion.pairingReceipt.size() > 32U * 1024U) {
            return {.error = ClientApiError::InvalidResponse};
        }
        completion.enrollment.session = std::move(*session);
        return {.value = std::move(completion)};
    }

    [[nodiscard]] ClientApiResult<SubscriptionStatus> fetchSubscription(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof)
    {
        if (!isReadContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(
                accessToken,
                MinimumSecretSize,
                MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }

        auto response = perform(
            "GET",
            "/v1/subscription",
            context,
            {},
            dpopProof,
            accessToken,
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        // Any 404, problem document or not: a server that predates the
        // capability answers with its framework's plain 404.
        if (response.status == 404) {
            return {.value = SubscriptionStatus{}};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) !=
                "application/json" ||
            response.body.isEmpty() || response.body.size() > 4096) {
            return {.error = ClientApiError::InvalidResponse};
        }
        auto parsed = parseSubscription(response.body);
        if (!parsed) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = std::move(*parsed)};
    }

    [[nodiscard]] std::optional<SubscriptionStatus> parseSubscription(
        const QByteArray& body) const
    {
        const auto document =
            parseJson(body, configuration_.maximumJsonDepth);
        if (!document ||
            !hasRequiredKeys(
                *document,
                {"schema", "plan", "expires_at", "auto_renew", "traffic",
                    "as_of"})) {
            return std::nullopt;
        }
        const auto isTitle = [](const std::string& value) {
            if (value.empty() || value.size() > 256U) {
                return false;
            }
            const QString text = QString::fromUtf8(
                value.data(), static_cast<qsizetype>(value.size()));
            if (text.toUtf8() !=
                    QByteArray(value.data(),
                        static_cast<qsizetype>(value.size())) ||
                text.size() > 64) {
                return false;
            }
            return std::ranges::none_of(text, [](const QChar character) {
                return character.unicode() < 0x20U ||
                    character.unicode() == 0x7FU;
            });
        };
        const auto readBytes =
            [](const Json& object, const char* key) -> std::optional<std::uint64_t> {
            const auto iterator = object.find(key);
            if (iterator == object.end() ||
                !iterator->is_number_unsigned()) {
                return std::nullopt;
            }
            const auto value = iterator->get<std::uint64_t>();
            if (value > 9007199254740991ULL) {
                return std::nullopt;
            }
            return value;
        };

        SubscriptionStatus status{.available = true};
        const auto schema = document->find("schema");
        if (!schema->is_number_unsigned() ||
            schema->get<std::uint64_t>() != 1U) {
            return std::nullopt;
        }

        const auto& plan = (*document)["plan"];
        if (!hasRequiredKeys(plan, {"title", "titles"}) ||
            !readString(plan, "title", 1U, 256U, status.title) ||
            !isTitle(status.title)) {
            return std::nullopt;
        }
        const auto& titles = plan["titles"];
        if (!titles.is_object() || titles.empty() || titles.size() > 8U) {
            return std::nullopt;
        }
        for (const auto& [language, title] : titles.items()) {
            if (language.size() != 2U ||
                !std::ranges::all_of(language, [](const char character) {
                    return character >= 'a' && character <= 'z';
                }) ||
                !title.is_string() ||
                !isTitle(title.get_ref<const std::string&>())) {
                return std::nullopt;
            }
            status.titles.emplace_back(
                language, title.get_ref<const std::string&>());
        }

        std::int64_t asOf{0};
        const auto autoRenew = document->find("auto_renew");
        if (!readDateTime(*document, "expires_at",
                status.expiresAtUnixSeconds) ||
            !readDateTime(*document, "as_of", asOf) ||
            !autoRenew->is_boolean()) {
            return std::nullopt;
        }
        status.autoRenew = autoRenew->get<bool>();

        const auto& traffic = (*document)["traffic"];
        if (!hasRequiredKeys(
                traffic,
                {"used_bytes", "limit_bytes", "device_used_bytes"})) {
            return std::nullopt;
        }
        const auto used = readBytes(traffic, "used_bytes");
        const auto deviceUsed = readBytes(traffic, "device_used_bytes");
        if (!used || !deviceUsed) {
            return std::nullopt;
        }
        status.usedBytes = *used;
        status.deviceUsedBytes = *deviceUsed;
        if (!traffic["limit_bytes"].is_null()) {
            const auto limit = readBytes(traffic, "limit_bytes");
            if (!limit || *limit == 0U) {
                return std::nullopt;
            }
            status.limitBytes = *limit;
        }
        return status;
    }

    [[nodiscard]] static bool isExitCode(const std::string_view value)
    {
        return value.size() >= 2U && value.size() <= 16U &&
            std::ranges::all_of(value, [](const char character) {
                return (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') ||
                    character == '_';
            });
    }

    [[nodiscard]] ClientApiResult<DeviceExits> exitsResult(
        const HttpResponse& response,
        const ClientRequestContext& context,
        const bool selection = false) const
    {
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        // As for the subscription: any 404 means the operator offers no
        // choice, including a server that predates the capability.
        if (response.status == 404 && !selection) {
            return {.value = DeviceExits{}};
        }
        if (response.status != 200) {
            ClientApiResult<DeviceExits> result{.retryAfter = response.retryAfter};
            result.error = problemError(response, context, &result.problemCode);
            return result;
        }
        if (normalizedContentType(response.contentType) !=
                "application/json" ||
            response.body.isEmpty() || response.body.size() > MaximumExitsResponseSize) {
            return {.error = ClientApiError::InvalidResponse};
        }
        const auto document =
            parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document || document->size() != 5U ||
            !hasRequiredKeys(
                *document,
                {"schema", "current", "choose_entry", "choose_exit",
                    "options"})) {
            return {.error = ClientApiError::InvalidResponse};
        }
        const auto schema = document->find("schema");
        // Schema 2 lists, per exit, the entries that reach it; schema 3 also
        // marks the exits this plan cannot select; schema 4 names the
        // protocols that never leave through another exit.
        const std::uint64_t schemaVersion =
            schema->is_number_unsigned() ? schema->get<std::uint64_t>() : 0U;
        const bool perExitEntries = schemaVersion >= 2U && schemaVersion <= 4U;
        const bool lockedExits = schemaVersion == 3U || schemaVersion == 4U;
        const bool exactExits = schemaVersion == 4U;
        const auto chooseEntry = document->find("choose_entry");
        const auto chooseExit = document->find("choose_exit");
        const auto& options = (*document)["options"];
        if (!chooseEntry->is_boolean() || !chooseExit->is_boolean()) {
            return {.error = ClientApiError::InvalidResponse};
        }
        DeviceExits exits{
            .available = true,
            .chooseEntry = chooseEntry->get<bool>(),
            .chooseExit = chooseExit->get<bool>(),
        };
        if (!schema->is_number_unsigned() ||
            (schema->get<std::uint64_t>() != 1U && !perExitEntries) ||
            !readString(*document, "current", 0U, 16U, exits.current) ||
            (!exits.current.empty() && !isExitCode(exits.current)) ||
            !options.is_array() || options.empty() || options.size() > 16U) {
            return {.error = ClientApiError::InvalidResponse};
        }
        for (const auto& item : options) {
            ExitOption option;
            const auto fields = (exactExits ? 6U : lockedExits ? 5U : perExitEntries ? 4U : 3U) +
                (item.contains("description") ? 1U : 0U) +
                (item.contains("ping_host") ? 1U : 0U) +
                (item.contains("entry_pings") ? 1U : 0U);
            if (item.size() != fields ||
                (exactExits && !item.contains("exact_protocols")) ||
                !(lockedExits
                        ? hasRequiredKeys(item, {"code", "region", "label", "entries", "locked"})
                        : perExitEntries
                        ? hasRequiredKeys(item, {"code", "region", "label", "entries"})
                        : hasRequiredKeys(item, {"code", "region", "label"})) ||
                !readString(item, "code", 2U, 16U, option.code) ||
                !isExitCode(option.code) ||
                !readString(item, "region", 2U, 2U, option.region) ||
                !profile::isServerCountryCode(option.region) ||
                !readExitLabel(item, option.label) ||
                !profile::readServerDescription(item, option.description) ||
                !profile::readOptionalServerPingHost(item, option.pingHost)) {
                return {.error = ClientApiError::InvalidResponse};
            }
            if (perExitEntries) {
                const auto& entries = item["entries"];
                if (!entries.is_array() || entries.empty() || entries.size() > 16U) {
                    return {.error = ClientApiError::InvalidResponse};
                }
                for (const auto& entry : entries) {
                    if (!entry.is_string() || !isExitCode(entry.get<std::string>()) ||
                        std::ranges::find(option.entries, entry.get<std::string>()) !=
                            option.entries.end()) {
                        return {.error = ClientApiError::InvalidResponse};
                    }
                    option.entries.push_back(entry.get<std::string>());
                }
            }
            if (lockedExits) {
                const auto& locked = item["locked"];
                if (!locked.is_boolean() ||
                    (locked.get<bool>() && option.code == exits.current)) {
                    return {.error = ClientApiError::InvalidResponse};
                }
                option.locked = locked.get<bool>();
            }
            if (exactExits) {
                const auto& protocols = item["exact_protocols"];
                if (!protocols.is_array() || protocols.size() > 8U) {
                    return {.error = ClientApiError::InvalidResponse};
                }
                for (const auto& protocol : protocols) {
                    // Same alphabet and length as an exit code. A protocol
                    // this version does not know simply matches nothing.
                    if (!protocol.is_string() || !isExitCode(protocol.get<std::string>()) ||
                        std::ranges::find(option.exactProtocols, protocol.get<std::string>()) !=
                            option.exactProtocols.end()) {
                        return {.error = ClientApiError::InvalidResponse};
                    }
                    option.exactProtocols.push_back(protocol.get<std::string>());
                }
            }
            if (const auto pings = item.find("entry_pings"); pings != item.end()) {
                if (!perExitEntries || option.locked || item.contains("ping_host") ||
                    !pings->is_array() || pings->empty() ||
                    pings->size() > option.entries.size()) {
                    return {.error = ClientApiError::InvalidResponse};
                }
                for (const auto& ping : *pings) {
                    ExitEntryPing measurement{};
                    if (!ping.is_object() || ping.size() != 2U ||
                        !readString(ping, "entry", 2U, 16U, measurement.entry) ||
                        std::ranges::find(option.entries, measurement.entry) == option.entries.end() ||
                        std::ranges::find(option.entryPings, measurement.entry, &ExitEntryPing::entry) !=
                            option.entryPings.end()) {
                        return {.error = ClientApiError::InvalidResponse};
                    }
                    const auto milliseconds = ping.find("rtt_ms");
                    if (milliseconds == ping.end() || !milliseconds->is_number_unsigned() ||
                        milliseconds->get<std::uint64_t>() > 5000U) {
                        return {.error = ClientApiError::InvalidResponse};
                    }
                    measurement.milliseconds = milliseconds->get<int>();
                    option.entryPings.push_back(std::move(measurement));
                }
            }
            exits.options.push_back(std::move(option));
        }
        return {.value = std::move(exits)};
    }

    [[nodiscard]] ClientApiResult<LocalNetworks> localNetworks(
        const ClientRequestContext& context, const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken, const std::string_view dpopProof,
        const LocalNetworkCommand& command)
    {
        const bool mutation = command.action != LocalNetworkAction::Refresh;
        const auto path = localNetworkRequestPath(command);
        auto encoded = localNetworkRequestBody(command);
        if (!path || !encoded || !(mutation ? isMutationContext(context) : isReadContext(context)) ||
            !profile::storage::isCanonicalUuid(deviceId) || (!command.audience.empty() && command.audience != deviceId) ||
            !isVisibleAscii(accessToken, MinimumSecretSize, MaximumAccessTokenSize) || !isDpopProof(dpopProof))
            return {.error = ClientApiError::InvalidRequest};
        SensitiveByteArray body;
        body.bytes().append(encoded->data(), static_cast<qsizetype>(encoded->size()));
        profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(encoded->data()),encoded->size()));
        auto response=perform(mutation ? "POST" : "GET", *path, context, body.bytes(), dpopProof,
            accessToken, {}, "application/json");
        if (response.error != ClientApiError::None) return {.error=response.error,.retryAfter=response.retryAfter};
        if (!mutation && response.status == 404) return {.value=LocalNetworks{}};
        if (response.status == 404 && (command.action == LocalNetworkAction::SetActive ||
            command.action == LocalNetworkAction::Rename)) return {.error=ClientApiError::CapabilityUnavailable};
        if (response.status != 200 && response.status != 201)
            return {.error=problemError(response,context),.retryAfter=response.retryAfter};
        if (normalizedContentType(response.contentType) != "application/json") return {.error=ClientApiError::InvalidResponse};
        const auto parsed=parseLocalNetworksDocument(std::string_view(response.body.constData(),static_cast<std::size_t>(response.body.size())));
        if (!parsed) return {.error=ClientApiError::InvalidResponse};
        return {.value=*parsed};
    }

    [[nodiscard]] ClientApiResult<DeviceExits> fetchExits(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof)
    {
        if (!isReadContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(
                accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        return exitsResult(
            perform("GET", "/v1/exits", context, {}, dpopProof, accessToken,
                {}, "application/json"),
            context);
    }

    [[nodiscard]] ClientApiResult<DeviceExits> selectExit(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof,
        const std::string_view exitCode)
    {
        if (!isMutationContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(
                accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof) || !isExitCode(exitCode)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        QByteArray body("{\"exit\":");
        appendJsonString(body, exitCode);
        body.append('}');
        return exitsResult(
            perform("POST", "/v1/exits", context, body, dpopProof,
                accessToken, {}, "application/json"),
            context, true);
    }

    [[nodiscard]] ClientApiResult<EntryControlDiscovery> fetchEntryControl(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof)
    {
        if (!isReadContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(accessToken, MinimumSecretSize, MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        const auto response = perform("GET", "/v1/entry-control", context, {}, dpopProof,
            accessToken, {}, "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status == 404) {
            return {.value = EntryControlDiscovery{}};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        if (normalizedContentType(response.contentType) != "application/json") {
            return {.error = ClientApiError::InvalidResponse};
        }
        auto discovery = parseEntryControlDiscovery(response.body);
        if (!discovery) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = std::move(*discovery)};
    }

    [[nodiscard]] ClientApiResult<DeviceExits> entryControlExits(
        const EntryControlDiscovery& discovery,
        const std::optional<std::string_view> exitCode)
    {
        if (exitCode && !isEntryControlCode(*exitCode)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        if (!tunnelRouteRequired_ || !tunnelRoute_ || !discovery.available || discovery.port == 0U) {
            return {.error = ClientApiError::TransportFailure};
        }
        const auto gateways = entryControlAddressesFor(discovery, tunnelRoute_->sourceAddresses);
        if (gateways.empty()) {
            return {.error = ClientApiError::TransportFailure};
        }
        // One budget for every gateway: at most six seconds, never past the
        // operation's own deadline, and cancelled with it.
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(6000);
        if (operationControl_.deadline && *operationControl_.deadline < deadline) {
            deadline = *operationControl_.deadline;
        }
        ClientApiResult<DeviceExits> last{.error = ClientApiError::TransportFailure};
        for (const auto& gateway : gateways) {
            if (operationControl_.stopToken.stop_requested()) {
                return {.error = ClientApiError::Cancelled};
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                return {.error = ClientApiError::RequestTimeout};
            }
            last = entryControlRequest(gateway, discovery.port, exitCode, deadline);
            // A switch is sent to one gateway only: once it may have been
            // delivered, another gateway must not receive it again.
            if (exitCode || last.succeeded() || last.error != ClientApiError::TransportFailure) {
                break;
            }
        }
        return last;
    }

    // One plain HTTP/1.1 exchange with an entry gateway, bound to the tunnel
    // like every tunnel-required Client API request. Inside the tunnel the
    // peer cryptography authenticates both ends; there is no TLS to pin.
    [[nodiscard]] ClientApiResult<DeviceExits> entryControlRequest(
        const std::string& gateway, const std::uint16_t port,
        const std::optional<std::string_view> exitCode,
        const std::chrono::steady_clock::time_point absoluteDeadline)
    {
        const auto budget = std::chrono::duration_cast<std::chrono::milliseconds>(
            absoluteDeadline - std::chrono::steady_clock::now());
        if (budget.count() < 1) {
            return {.error = ClientApiError::RequestTimeout};
        }
        QUrl url;
        url.setScheme(QStringLiteral("http"));
        url.setHost(QString::fromStdString(gateway));
        url.setPort(port);
        url.setPath(exitCode ? QStringLiteral("/v1/entry/exit") : QStringLiteral("/v1/entry/exits"));
        QtTunnelBoundProxy proxy(*tunnelRoute_, url, false, 53, absoluteDeadline);
        if (!proxy.ready()) {
            return {.error = ClientApiError::TransportFailure};
        }
        QNetworkAccessManager manager;
        manager.setProxy(proxy.proxy());
        manager.setCookieJar(new RejectingCookieJar(&manager));
        manager.setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy);
        manager.setTransferTimeout(std::chrono::milliseconds::zero());
        QNetworkRequest request(url);
        request.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
        request.setRawHeader("Connection", "close");
        request.setRawHeader("Accept", "application/json");
        QByteArray body;
        if (exitCode) {
            body = "{\"exit\":";
            appendJsonString(body, *exitCode);
            body.append('}');
            request.setHeader(QNetworkRequest::ContentTypeHeader, QByteArrayLiteral("application/json"));
        }
        QNetworkReply* reply = exitCode ? manager.post(request, body) : manager.get(request);
        reply->setReadBufferSize(16384);
        QEventLoop loop;
        QTimer deadline;
        deadline.setSingleShot(true);
        QTimer cancellationPoll;
        bool timedOut = false;
        bool cancelled = false;
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&] {
            timedOut = true;
            reply->abort();
        });
        if (operationControl_.stopToken.stop_possible()) {
            cancellationPoll.setInterval(25);
            QObject::connect(&cancellationPoll, &QTimer::timeout, &loop, [&] {
                if (operationControl_.stopToken.stop_requested()) {
                    cancelled = true;
                    reply->abort();
                }
            });
            cancellationPoll.start();
        }
        deadline.start(budget);
        if (!reply->isFinished()) {
            loop.exec(QEventLoop::ExcludeUserInputEvents);
        }
        deadline.stop();
        cancellationPoll.stop();
        const QVariant statusAttribute = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute);
        const int status = statusAttribute.isValid() ? statusAttribute.toInt() : 0;
        const QByteArray payload = reply->read(8193);
        const auto networkError = reply->error();
        reply->deleteLater();
        if (cancelled) {
            return {.error = ClientApiError::Cancelled};
        }
        if (timedOut) {
            return {.error = ClientApiError::RequestTimeout};
        }
        if (status == 0) {
            return {.error = ClientApiError::TransportFailure};
        }
        if (status == 429) {
            return {.error = ClientApiError::RateLimited};
        }
        if (status == 409) {
            return {.error = ClientApiError::Conflict};
        }
        if (status != 200 || networkError != QNetworkReply::NoError || payload.size() > 8192) {
            // 404: this device is unknown to the entry (another protocol,
            // or not exported yet); 503: no current snapshot there.
            return {.error = ClientApiError::CapabilityUnavailable};
        }
        const auto document = parseJson(payload, 4);
        auto exits = document ? entryControlExitsFromJson(*document) : std::nullopt;
        if (!exits) {
            return {.error = ClientApiError::InvalidResponse};
        }
        if (exitCode && exits->current != *exitCode) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {.value = std::move(*exits)};
    }

    [[nodiscard]] ClientApiResult<ReconcileResponse> reconcileProfile(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::string_view profileId,
        const ReconcileReason reason,
        const std::uint64_t lastAcceptedVersion,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof)
    {
        const std::string_view reasonCode =
            reconcileReasonCode(reason);
        if (!isMutationContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !profile::storage::isCanonicalUuid(profileId) ||
            reasonCode == "unknown" ||
            !isVisibleAscii(
                accessToken,
                MinimumSecretSize,
                MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }

        SensitiveByteArray body;
        body.bytes().append("{\"profile_id\":");
        appendJsonString(body.bytes(), profileId);
        body.bytes().append(",\"reason\":");
        appendJsonString(body.bytes(), reasonCode);
        body.bytes().append(",\"last_accepted_version\":");
        body.bytes().append(
            QByteArray::number(lastAcceptedVersion));
        body.bytes().append('}');

        auto response = perform(
            "POST",
            "/v1/profile/reconcile",
            context,
            body.bytes(),
            dpopProof,
            accessToken,
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 202) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        auto operation = parseOperation(response, false);
        if (!operation) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {
            .value =
                ReconcileResponse{
                    .operationId = std::move(operation->first),
                },
        };
    }

    [[nodiscard]] ClientApiResult<RevokeResponse> revokeDevice(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof)
    {
        if (!isMutationContext(context) ||
            !profile::storage::isCanonicalUuid(deviceId) ||
            !isVisibleAscii(
                accessToken,
                MinimumSecretSize,
                MaximumAccessTokenSize) ||
            !isDpopProof(dpopProof)) {
            return {.error = ClientApiError::InvalidRequest};
        }

        const std::string path =
            "/v1/devices/" + std::string(deviceId);
        auto response = perform(
            "DELETE",
            path,
            context,
            {},
            dpopProof,
            accessToken,
            {},
            "application/json");
        if (response.error != ClientApiError::None) {
            return {.error = response.error, .retryAfter = response.retryAfter};
        }
        if (response.status != 200) {
            return {.error = problemError(response, context), .retryAfter = response.retryAfter};
        }
        auto operation = parseOperation(response, true);
        if (!operation) {
            return {.error = ClientApiError::InvalidResponse};
        }
        return {
            .value =
                RevokeResponse{
                    .operationId = std::move(operation->first),
                },
        };
    }

private:
    void validateConfiguration()
    {
        if (configuration_.transportMode != ClientApiTransportMode::HttpsTcp &&
            configuration_.transportMode != ClientApiTransportMode::Http3Udp) {
            throw std::invalid_argument("invalid Client API transport mode");
        }
        if (!isValidClientApiTrustConfiguration(configuration_.transportMode, configuration_.trustMode,
            configuration_.trustedCaPem, configuration_.leafCertificateSha256, configuration_.spkiSha256)) {
            throw std::invalid_argument("invalid Client API trust configuration");
        }
        if (!configuration_.tcpFallbackSpkiSha256.empty() &&
            !isValidClientApiTrustConfiguration(ClientApiTransportMode::HttpsTcp,
                ClientApiTrustMode::SpkiSha256, {}, {}, configuration_.tcpFallbackSpkiSha256)) {
            throw std::invalid_argument("invalid Client API TCP fallback SPKI");
        }
        if (configuration_.transportMode == ClientApiTransportMode::Http3Udp &&
            (configuration_.trustedCaPem.size() > 256U * 1024U ||
             configuration_.requestDeadline > std::chrono::seconds(30) ||
             configuration_.maximumRequestBytes > 512U * 1024U ||
             configuration_.maximumResponseBytes > 8U * 1024U * 1024U ||
             configuration_.maximumResponseHeaderBytes > 64U * 1024U)) {
            throw std::invalid_argument("invalid Client API UDP bounds");
        }
        if (configuration_.profileBootId.empty() ==
                configuration_.profileBootElapsedMilliseconds.has_value() ||
            (!configuration_.profileBootId.empty() &&
             !agent::isValidProfileBootSessionId(configuration_.profileBootId))) {
            throw std::invalid_argument("invalid Client API profile boot identity");
        }
        if (!configuration_.appVersion.empty() &&
            (configuration_.appVersion.size() > 64U ||
             !isSemanticVersion(configuration_.appVersion))) {
            throw std::invalid_argument("invalid Client API application version");
        }
        if (configuration_.requestDeadline <=
                std::chrono::milliseconds::zero() ||
            configuration_.requestDeadline >
                std::chrono::minutes(5) ||
            configuration_.maximumRequestBytes == 0U ||
            configuration_.maximumRequestBytes > 1024U * 1024U ||
            configuration_.maximumErrorResponseBytes == 0U ||
            configuration_.maximumResponseBytes <
                configuration_.maximumErrorResponseBytes ||
            configuration_.maximumResponseBytes >
                16U * 1024U * 1024U ||
            configuration_.maximumResponseHeaderBytes == 0U ||
            configuration_.maximumResponseHeaderBytes >
                1024U * 1024U ||
            configuration_.maximumJsonDepth < 1 ||
            configuration_.maximumJsonDepth > 64) {
            throw std::invalid_argument(
                "invalid Qt Network Client API bounds");
        }

        if (!configuration_.baseUrl.empty() &&
            !applyOrigin(configuration_.baseUrl)) {
            throw std::invalid_argument(
                "invalid Client API base URL");
        }
        if (!configuration_.baseUrl.empty() &&
            configuration_.trustMode == ClientApiTrustMode::SpkiSha256 && !secureTransport_) {
            throw std::invalid_argument("SPKI Client API origin requires HTTPS");
        }

        if (!configuration_.trustedCaPem.empty()) {
            pinnedRoots_ = QSslCertificate::fromData(
                toByteArray(configuration_.trustedCaPem),
                QSsl::Pem);
            // A pinned bundle that parses to nothing would leave the platform
            // store in charge — the exact outcome pinning exists to prevent,
            // reached silently and only observable as "it still works".
            if (pinnedRoots_.isEmpty()) {
                throw std::invalid_argument(
                    "Client API trusted CA bundle holds no certificate");
            }
        }
    }

public:
    [[nodiscard]] bool setOrigin(const std::string_view origin)
    {
        const auto previousUrl = baseUrl_;
        const bool previousSecure = secureTransport_;
        if (origin.empty()) {
            baseUrl_ = QUrl{};
            secureTransport_ = true;
        } else if (!applyOrigin(std::string(origin))) {
            return false;
        }
        if (compiledTrustMode_ == ClientApiTrustMode::SpkiSha256 && !secureTransport_) {
            baseUrl_ = previousUrl;
            secureTransport_ = previousSecure;
            return false;
        }
        configuration_.trustMode = compiledTrustMode_;
        configuration_.trustedCaPem = compiledCaPem_;
        configuration_.leafCertificateSha256 = compiledLeafPin_;
        configuration_.spkiSha256 = compiledSpkiPin_;
        manager_.clearAccessCache();
        return true;
    }

    [[nodiscard]] bool setSignedOrigin(const std::string_view origin,
        const std::string_view spkiPin)
    {
        if (!isValidClientApiTrustConfiguration(configuration_.transportMode,
                ClientApiTrustMode::SpkiSha256, {}, {}, spkiPin)) {
            return false;
        }
        const auto previousUrl = baseUrl_;
        const bool previousSecure = secureTransport_;
        if (!applyOrigin(std::string(origin), true)) {
            return false;
        }
        if (!secureTransport_) {
            baseUrl_ = previousUrl;
            secureTransport_ = previousSecure;
            return false;
        }
        configuration_.trustMode = ClientApiTrustMode::SpkiSha256;
        configuration_.trustedCaPem.clear();
        configuration_.leafCertificateSha256.clear();
        configuration_.spkiSha256 = spkiPin;
        manager_.clearAccessCache();
        return true;
    }

    [[nodiscard]] bool setTunnelRoute(const bool required,
        std::optional<agent::LocalAgentTunnelRoute> route)
    {
        // Invalid updates cannot leave a stale route or a direct fallback active.
        tunnelRouteRequired_ = required || route.has_value();
        tunnelRoute_.reset();
        if (route && (!required || !agent::isValidLocalAgentTunnelRoute(*route))) {
            return false;
        }
        tunnelRoute_ = std::move(route);
        return true;
    }

    [[nodiscard]] bool setProfileBootContext(const std::string_view bootId,
        const std::optional<std::uint64_t> elapsedMilliseconds)
    {
        if (bootId.empty() == elapsedMilliseconds.has_value() ||
            (!bootId.empty() && !agent::isValidProfileBootSessionId(bootId))) {
            return false;
        }
        configuration_.profileBootId = bootId;
        configuration_.profileBootElapsedMilliseconds = elapsedMilliseconds;
        return true;
    }

    // Validates an origin and adopts it. Split out of the constructor because
    // the entry origin is chosen from the access key, which arrives long after
    // this object is built.
    [[nodiscard]] bool applyOrigin(const std::string& origin, const bool signedSpki = false)
    {
        QUrl candidate =
            QUrl::fromEncoded(toByteArray(origin), QUrl::StrictMode);
        const QString path = candidate.path();
        if (!candidate.isValid() || candidate.host().isEmpty() ||
            !candidate.userName().isEmpty() ||
            !candidate.password().isEmpty() ||
            candidate.hasQuery() || candidate.hasFragment() ||
            (!path.isEmpty() && path != QStringLiteral("/")) ||
            candidate.port() == 0) {
            return false;
        }

        const QString scheme = candidate.scheme().toLower();
        bool secure = false;
        if (scheme == QStringLiteral("https")) {
            secure = true;
        } else if (
            scheme == QStringLiteral("http") &&
            configuration_.allowInsecureLoopbackForTests &&
            isLoopbackHost(candidate.host())) {
            secure = false;
        } else {
            return false;
        }

        if (configuration_.transportMode == ClientApiTransportMode::Http3Udp && !secure) return false;
        if (configuration_.transportMode == ClientApiTransportMode::Http3Udp &&
            !signedSpki &&
            configuration_.trustMode != ClientApiTrustMode::SpkiSha256 &&
            configuration_.tcpFallbackSpkiSha256.empty() &&
            (!secure || QHostAddress(candidate.host()).protocol() != QAbstractSocket::IPv4Protocol ||
             QHostAddress(candidate.host()).toString() != candidate.host())) return false;

        candidate.setPath(QString{});
        baseUrl_ = std::move(candidate);
        secureTransport_ = secure;
        return true;
    }

private:
    [[nodiscard]] HttpResponse perform(
        const QByteArray& method, const std::string_view path,
        const ClientRequestContext& context, const QByteArray& body,
        const std::string_view dpopProof, const std::span<const std::uint8_t> accessToken,
        const std::string_view entityTag, const QByteArray& accept,
        const std::string_view noticesLocale = {}, const bool subscriptionSchemaTwo = false,
        const std::size_t responseByteLimit = 0U,
        const ClientApiRequestControl& requestControl = {})
    {
        auto control = requestControl;
        const bool exitSelection = method == "POST" && path == "/v1/exits";
        const bool completion = method == "POST" && (path == "/v1/enrollment/complete" ||
            (path.starts_with("/v1/pairing/") && path.ends_with("/complete")));
        const auto budget = exitSelection ? std::chrono::milliseconds(ExitSwitchTimeout)
            : completion ? std::chrono::milliseconds(30000) : configuration_.requestDeadline;
        const auto originalDeadline = std::chrono::steady_clock::now() + budget;
        if (!control.deadline || originalDeadline < *control.deadline) control.deadline = originalDeadline;
        if (operationControl_.deadline && *operationControl_.deadline < *control.deadline)
            control.deadline = operationControl_.deadline;
        if (operationControl_.stopToken.stop_possible()) control.stopToken = operationControl_.stopToken;

        std::string currentProof(dpopProof);
        unsigned retries = 0U;
        std::optional<HttpResponse> pendingExit;
        for (;;) {
            auto response = performOnce(method, path, context, body, currentProof, accessToken,
                entityTag, accept, noticesLocale, subscriptionSchemaTwo, responseByteLimit, control);
            if (response.error == ClientApiError::RequestTimeout && pendingExit) {
                // A single exchange has a shorter budget than the selection.
                // Continue with the last validated delay and logical request.
                response = std::move(*pendingExit);
                pendingExit.reset();
            }
            if (response.error != ClientApiError::None || response.status < 400) return response;
            const auto error = problemError(response, context);
            const bool inProgress = error == ClientApiError::RequestInProgress;
            const bool transientChallenge = path == "/v1/enrollment/challenge" &&
                error == ClientApiError::ServerUnavailable && retries < 2U;
            // Preserve validated body scheduling metadata even when the
            // operation has no time left to wait; outer owners must honor it.
            if (error != ClientApiError::InvalidResponse) {
                if (auto document = normalizedContentType(response.contentType) == "application/problem+json"
                        ? parseJson(response.body, configuration_.maximumJsonDepth) : std::nullopt; document) {
                    for (const auto name : {"retry_after_sec", "retry_after_seconds", "retry_after"}) if (document->contains(name)) {
                        const auto bodyDelay = std::chrono::milliseconds(std::chrono::seconds(
                            document->at(name).get<std::uint64_t>()));
                        response.retryAfter = (std::max)(response.retryAfter.value_or(std::chrono::milliseconds(0)), bodyDelay);
                    }
                }
            }
            const bool recovery = error == ClientApiError::ProvisioningFailed && response.retryAfter.has_value();
            // Optional mutations (diagnostics in particular) keep their
            // established one-attempt delivery contract.
            if (exitSelection ? (!inProgress || !response.retryAfter)
                : ((!inProgress && !transientChallenge && !recovery) || path == "/v1/diagnostics" ||
                    retries >= 30U || (recovery && retries >= 2U)))
                return response;
            if (!currentProof.empty() && !context.freshDpopProof) return response;

            const auto minimumDelay = recovery ? std::chrono::milliseconds(1000U << retries)
                : std::chrono::milliseconds(100);
            const auto delay = (std::max)(minimumDelay,
                response.retryAfter.value_or(std::chrono::milliseconds(1000)));
            if (std::chrono::steady_clock::now() + delay >= *control.deadline) return response;

            QEventLoop loop;
            QTimer pause;
            // Retry-After and exponential backoff are minimum delays. The
            // default coarse timer may fire 5% early and violate both.
            pause.setTimerType(Qt::PreciseTimer);
            pause.setSingleShot(true);
            QObject::connect(&pause, &QTimer::timeout, &loop, &QEventLoop::quit);
            QTimer cancellation;
            if (control.stopToken.stop_possible()) {
                cancellation.setInterval(25);
                QObject::connect(&cancellation, &QTimer::timeout, &loop, [&] {
                    if (control.stopToken.stop_requested()) loop.quit();
                });
                cancellation.start();
            }
            pause.start(delay);
            if (!control.stopToken.stop_requested()) loop.exec(QEventLoop::ExcludeUserInputEvents);
            if (control.stopToken.stop_requested()) {
                response.error = ClientApiError::Cancelled;
                return response;
            }
            if (std::chrono::steady_clock::now() >= *control.deadline) return response;
            if (!currentProof.empty()) {
                std::optional<std::string> fresh;
                try { fresh = context.freshDpopProof(accessToken.empty() ? std::string_view{} :
                    std::string_view(reinterpret_cast<const char*>(accessToken.data()), accessToken.size())); }
                catch (...) { fresh.reset(); }
                if (!fresh || !isDpopProof(*fresh) || *fresh == currentProof) return response;
                currentProof = std::move(*fresh);
            }
            if (exitSelection) pendingExit = std::move(response);
            ++retries;
        }
    }

    [[nodiscard]] HttpResponse performOnce(
        const QByteArray& method,
        const std::string_view path,
        const ClientRequestContext& context,
        const QByteArray& body,
        const std::string_view dpopProof,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view entityTag,
        const QByteArray& accept,
        const std::string_view noticesLocale = {},
        const bool subscriptionSchemaTwo = false,
        const std::size_t responseByteLimit = 0U,
        const ClientApiRequestControl& requestControl = {})
    {
        auto control = requestControl;
        if (operationControl_.deadline &&
            (!control.deadline || *operationControl_.deadline < *control.deadline)) {
            control.deadline = operationControl_.deadline;
        }
        // Enrollment never supplies a separate per-request token. Diagnostic
        // callers keep their own token when no operation scope is installed.
        if (operationControl_.stopToken.stop_possible()) {
            control.stopToken = operationControl_.stopToken;
        }
        HttpResponse response;
        const auto requestStarted = std::chrono::steady_clock::now();
        if (control.stopToken.stop_requested()) {
            response.error = ClientApiError::Cancelled;
            return response;
        }
        if (control.deadline && requestStarted >= *control.deadline) {
            response.error = ClientApiError::RequestTimeout;
            return response;
        }
        if (baseUrl_.isEmpty() || QCoreApplication::instance() == nullptr ||
            QThread::currentThread() != manager_.thread() ||
            static_cast<std::size_t>(body.size()) >
                configuration_.maximumRequestBytes) {
            response.error = ClientApiError::TransportFailure;
            return response;
        }

        QUrl url = baseUrl_;
        url.setPath(
            QString::fromLatin1(
                path.data(), static_cast<qsizetype>(path.size())),
            QUrl::DecodedMode);
        if (!noticesLocale.empty()) {
            url.setQuery(QStringLiteral("locale=") +
                QString::fromLatin1(noticesLocale.data(), static_cast<qsizetype>(noticesLocale.size())));
        }
        const auto effectiveResponseLimit = responseByteLimit == 0U
            ? configuration_.maximumResponseBytes
            : (std::min)(responseByteLimit, configuration_.maximumResponseBytes);
        QNetworkRequest request(url);
        request.setAttribute(
            QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::ManualRedirectPolicy);
        request.setMaximumRedirectsAllowed(0);
        // Keep each exit-switch exchange within the UDP helper's 30 s limit.
        // perform() owns the longer deadline shared by all exit-switch polls.
        const bool pairingCompletion =
            method == "POST" && path.starts_with("/v1/pairing/") &&
            path.ends_with("/complete");
        const bool longExchange = method == "POST" &&
            (path == "/v1/enrollment/complete" || path == "/v1/exits" || pairingCompletion);
        const auto configuredBudget = longExchange ? std::chrono::milliseconds(30000)
            : configuration_.requestDeadline;
        const auto absoluteDeadline = control.deadline
            ? (std::min)(*control.deadline, requestStarted + configuredBudget)
            : requestStarted + configuredBudget;
        const auto remainingBudget = [&] {
            return std::chrono::ceil<std::chrono::milliseconds>(
                absoluteDeadline - std::chrono::steady_clock::now());
        };
        const auto requestDeadline = remainingBudget();
        if (requestDeadline.count() < 1) {
            response.error = ClientApiError::RequestTimeout;
            return response;
        }
        request.setTransferTimeout(std::chrono::milliseconds::zero());
        request.setDecompressedSafetyCheckThreshold(0);
        request.setAttribute(
            QNetworkRequest::CacheLoadControlAttribute,
            QNetworkRequest::AlwaysNetwork);
        request.setAttribute(
            QNetworkRequest::CacheSaveControlAttribute,
            false);
        request.setAttribute(
            QNetworkRequest::CookieLoadControlAttribute,
            QNetworkRequest::Manual);
        request.setAttribute(
            QNetworkRequest::CookieSaveControlAttribute,
            QNetworkRequest::Manual);
        request.setAttribute(
            QNetworkRequest::AuthenticationReuseAttribute,
            QNetworkRequest::Manual);
        request.setAttribute(
            QNetworkRequest::Http2CleartextAllowedAttribute,
            false);
        request.setRawHeader("Accept", accept);
        if (subscriptionSchemaTwo) {
            request.setRawHeader("X-RB-Subscription-Schema", "2");
        }
        request.setRawHeader("Accept-Encoding", "identity");
        request.setRawHeader(
            "User-Agent", "Devour/0.1 ClientApi/1");
#ifdef _WIN32
        // The deployed 0.4.3 release predates LAN support. Advertise the
        // binary's routing support explicitly instead of inferring it from
        // app_version. Other platforms must opt in after their native path
        // implements the same protected LAN policy.
        if (path == "/v1/profile" || path == "/v1/enrollment/challenge" ||
            path == "/v1/enrollment/complete" || path == "/v1/pairing/claim" ||
            pairingCompletion) {
            request.setRawHeader("X-RB-LAN-Capabilities", "lan-profile-v1");
        }
        if (path == "/v1/profile" || path == "/v1/profile/reconcile" ||
            path == "/v1/enrollment/challenge" || path == "/v1/enrollment/complete" ||
            path == "/v1/pairing/claim" || pairingCompletion) {
            request.setRawHeader("X-RB-Local-Network-Capabilities", "local-network-v1");
        }
#endif
        if ((path == "/v1/profile" || path == "/v1/enrollment/complete" ||
                pairingCompletion) &&
            !configuration_.profileBootId.empty()) {
            request.setRawHeader("X-Devour-Profile-Boot-ID",
                toByteArray(configuration_.profileBootId));
            request.setRawHeader("X-Devour-Profile-Boot-Elapsed-Ms",
                QByteArray::number(static_cast<qulonglong>(
                    *configuration_.profileBootElapsedMilliseconds)));
        }
        if (path == "/v1/locations") {
            request.setRawHeader("X-RB-Locations-Capabilities", "locations-v1");
        }
        if ((path == "/v1/profile" || path == "/v1/exits" || path == "/v1/locations" ||
                path == "/v1/catalog") &&
            !configuration_.appVersion.empty()) {
            // Capability advertisement only: authentication remains DPoP.
            // Enrollment may predate a binary/agent protocol upgrade, the
            // exits document grows per-exit entries for versions that read
            // them, and the catalog lists protocols (AmneziaWG from 0.3.40)
            // only to versions that can run them.
            request.setRawHeader("X-Devour-Client-Version",
                toByteArray(configuration_.appVersion));
        }
        if (path == "/v1/profile" && context.requiredProfileVersion) {
            request.setRawHeader("X-Devour-Profile-Refresh", "required");
            request.setRawHeader("X-Devour-Profile-Min-Version",
                QByteArray::number(static_cast<qulonglong>(*context.requiredProfileVersion)));
        }
        request.setRawHeader(
            "X-Request-ID", toByteArray(context.requestId));
        if (!context.idempotencyKey.empty()) {
            request.setRawHeader(
                "Idempotency-Key",
                toByteArray(context.idempotencyKey));
        }
        if (!dpopProof.empty()) {
            request.setRawHeader("DPoP", toByteArray(dpopProof));
        }
        SensitiveByteArray authorization;
        if (!accessToken.empty()) {
            authorization.bytes().append("DPoP ");
            authorization.bytes().append(toByteArray(accessToken));
            request.setRawHeader(
                "Authorization", authorization.bytes());
        }
        if (!entityTag.empty()) {
            request.setRawHeader(
                "If-None-Match", toByteArray(entityTag));
        }
        if (!body.isEmpty()) {
            request.setHeader(
                QNetworkRequest::ContentTypeHeader,
                QStringLiteral("application/json"));
        }
        if (secureTransport_) {
            auto ssl = QSslConfiguration::defaultConfiguration();
            ssl.setPeerVerifyMode(QSslSocket::VerifyPeer);
            ssl.setProtocol(QSsl::TlsV1_2OrLater);
            if (configuration_.trustMode == ClientApiTrustMode::CertificateAuthority && !pinnedRoots_.isEmpty()) {
                // Replaces the platform roots rather than extending them, so
                // the set of authorities that can impersonate this service is
                // exactly the one we operate. Verification itself stays with
                // Qt: chain signatures, validity window, and the address or
                // name in the certificate are all still checked. The separate
                // HTTP/3-only leaf-pin mode is verified by the pinned helper.
                ssl.setCaCertificates(pinnedRoots_);
            }
            request.setSslConfiguration(ssl);
        }

        const auto tcpSpki = configuration_.trustMode == ClientApiTrustMode::SpkiSha256
            ? configuration_.spkiSha256 : configuration_.tcpFallbackSpkiSha256;
        const bool udpSupportedOrigin = QHostAddress(url.host()).protocol() == QAbstractSocket::IPv4Protocol &&
            QHostAddress(url.host()).toString() == url.host();
        // A caller without an identity issuer (e.g. pairing) must never send
        // the same opaque proof on two transports. Use independently pinned
        // HTTPS first, before UDP can consume its jti. Without a TCP trust pin,
        // the existing one-shot UDP-only behavior remains unchanged.
        const bool opaqueProofRequiresTcp = !dpopProof.empty() &&
            !context.freshDpopProof && !tcpSpki.empty();
        const bool originProbe = path == "/healthz";
        const bool readRequest = method == "GET";
        const auto originKey = baseUrl_.toString(QUrl::FullyEncoded).toStdString() + '\0' + tcpSpki;
        const auto blocked = udpBlockedUntil_.find(originKey);
        const bool udpRecentlyBlocked = !originProbe && !tcpSpki.empty() && blocked != udpBlockedUntil_.end() &&
            std::chrono::steady_clock::now() < blocked->second;
        bool rememberTcpOnSuccess = false;
        bool udpDeliveryPossible = false;
        const auto validateUdpResponse = [&](const QtClientApiUdpResponse& received, HttpResponse& decoded) {
            if (!validateResponseMetadata(received.headers, context, effectiveResponseLimit, decoded) ||
                decoded.status < 100 || decoded.status > 599 ||
                (decoded.status >= 300 && decoded.status <= 399 && decoded.status != 304)) {
                decoded.error = ClientApiError::InvalidResponse;
            }
            for (const auto& [name, value] : received.headers) {
                if (name.compare("Transfer-Encoding", Qt::CaseInsensitive) == 0 ||
                    (decoded.status != 304 && name.compare("Content-Length", Qt::CaseInsensitive) == 0 &&
                        value.toLongLong() != decoded.body.size())) decoded.error = ClientApiError::InvalidResponse;
            }
        };
        const auto usableOriginProbe = [](const HttpResponse& probe) {
            return probe.error == ClientApiError::None &&
                (probe.status == 200 || (probe.status >= 400 && probe.status < 500));
        };
        std::future<QtClientApiUdpResponse> pendingUdpProbe;
        std::jthread udpProbeWorker;
        const auto takeUdpProbe = [&](const bool wait) -> std::optional<HttpResponse> {
            if (!pendingUdpProbe.valid() || (!wait && pendingUdpProbe.wait_for(std::chrono::milliseconds::zero()) !=
                    std::future_status::ready)) return std::nullopt;
            auto received = pendingUdpProbe.get();
            if (activeTrace_) activeTrace_->udpDiagnostics(received);
            if (received.error != QtClientApiUdpError::None || control.stopToken.stop_requested()) return std::nullopt;
            HttpResponse result;
            result.status = received.status;
            result.body = std::move(received.body);
            validateUdpResponse(received, result);
            if (!usableOriginProbe(result)) return std::nullopt;
            if (activeTrace_) {
                activeTrace_->httpStatus(result.status);
                activeTrace_->route(tunnelRouteRequired_ ? ApiRouteOutcome::UdpBound : ApiRouteOutcome::UdpDirect);
            }
            return result;
        };
        if (configuration_.transportMode == ClientApiTransportMode::Http3Udp &&
            udpSupportedOrigin && !opaqueProofRequiresTcp && !udpRecentlyBlocked) {
            if (tunnelRouteRequired_ && (!tunnelRoute_ || isLoopbackHost(url.host()))) {
                if (activeTrace_) activeTrace_->route(!tunnelRoute_ ? ApiRouteOutcome::RequiredMissing : ApiRouteOutcome::RejectedLoopbackOrigin);
                response.error = ClientApiError::TransportFailure;
                return response;
            }
            // The UDP share covers the helper's three-second handshake and IPC reply.
            // The TCP probe can start before this share expires.
            const auto udpBudget = originProbe && !tcpSpki.empty()
                ? (std::min)(remainingBudget(), ClientApiOriginProbeUdpShare)
                : remainingBudget();
            if (control.stopToken.stop_requested() || udpBudget.count() < 1) {
                response.error = control.stopToken.stop_requested()
                    ? ClientApiError::Cancelled : ClientApiError::RequestTimeout;
                return response;
            }
            QtClientApiUdpRequest udpRequest{
                .method = method, .url = url, .body = body,
                .trustedCaPem = toByteArray(configuration_.trustedCaPem),
                .deadline = udpBudget,
                .maximumResponseBytes = effectiveResponseLimit,
                .maximumResponseHeaderBytes = configuration_.maximumResponseHeaderBytes,
                .route = tunnelRouteRequired_ ? tunnelRoute_ : std::nullopt,
                .trustMode = configuration_.trustMode,
                .leafCertificateSha256 = configuration_.leafCertificateSha256,
                .spkiSha256 = configuration_.spkiSha256,
            };
            udpRequest.stopToken = control.stopToken;
            udpRequest.absoluteDeadline = tcpSpki.empty() ? absoluteDeadline
                : (std::min)(absoluteDeadline, std::chrono::steady_clock::now() + udpBudget);
            udpRequest.allowLegacySchemaRetry = !(method == "POST" && path == "/v1/diagnostics");
            for (const auto& name : request.rawHeaderList()) udpRequest.headers.emplace_back(name, request.rawHeader(name));
            const QtClientApiUdpConfiguration udpConfiguration{configuration_.udpHelperPath, configuration_.udpHelperExpectedSha256};
            if (originProbe && readRequest && !tcpSpki.empty()) {
                // This credential-free GET can overlap an independently pinned TCP GET.
                // Leave time for TCP without shortening QUIC's authenticated response window.
                std::promise<QtClientApiUdpResponse> completion;
                auto result = completion.get_future();
                try {
                    udpProbeWorker = std::jthread([udpConfiguration, udpRequest = std::move(udpRequest),
                            completion = std::move(completion)](const std::stop_token workerStop) mutable {
                        std::stop_source stop;
                        std::stop_callback caller(udpRequest.stopToken, [&] { stop.request_stop(); });
                        std::stop_callback worker(workerStop, [&] { stop.request_stop(); });
                        udpRequest.stopToken = stop.get_token();
                        completion.set_value(performQtClientApiUdpRequest(udpConfiguration, udpRequest));
                    });
                    pendingUdpProbe = std::move(result);
                    if (pendingUdpProbe.wait_for((std::min)(remainingBudget(), OriginProbeTcpStartDelay)) ==
                            std::future_status::ready) {
                        if (auto probe = takeUdpProbe(false)) return std::move(*probe);
                    }
                } catch (const std::system_error&) {
                    // A local thread launch failure leaves the TCP probe available.
                }
            } else {
                auto received = performQtClientApiUdpRequest(udpConfiguration, udpRequest);
                if (activeTrace_) activeTrace_->udpDiagnostics(received);
                if (activeTrace_) {
                    const bool ok = received.error == QtClientApiUdpError::None;
                    activeTrace_->route(!ok ? ApiRouteOutcome::UdpUnavailable
                        : tunnelRouteRequired_ ? ApiRouteOutcome::UdpBound : ApiRouteOutcome::UdpDirect);
                }
                response.status = received.status;
                response.body = std::move(received.body);
                if (activeTrace_) activeTrace_->httpStatus(response.status);
                if (control.stopToken.stop_requested() || received.error == QtClientApiUdpError::Cancelled) {
                    response.error = ClientApiError::Cancelled;
                    return response;
                }
                if (std::chrono::steady_clock::now() >= absoluteDeadline) {
                    response.error = ClientApiError::RequestTimeout;
                    return response;
                }
                if (received.error != QtClientApiUdpError::None) {
                    const bool knownNotDelivered = qtClientApiUdpRequestKnownNotDelivered(received);
                    udpDeliveryPossible = !knownNotDelivered;
                    const bool helperExited = received.localFailure == QtClientApiUdpLocalFailure::HelperExited;
                    // A local abort is a real transport failure even when the
                    // operation still has time left. It does not prove non-delivery.
                    const bool tlsRefused = received.helperError == QtClientApiUdpHelperError::TlsVerification;
                    const auto unavailableError = tlsRefused && (readRequest || knownNotDelivered)
                        ? ClientApiError::TlsIntercepted : knownNotDelivered || helperExited
                            ? ClientApiError::TransportFailure : ClientApiError::RequestTimeout;
                    if (received.error == QtClientApiUdpError::InvalidResponse || tcpSpki.empty()) {
                        response.error = received.error == QtClientApiUdpError::InvalidResponse
                            ? ClientApiError::InvalidResponse : unavailableError;
                        return response;
                    }
                    // Retry any unavailable UDP transport only for reads or an
                    // already validated idempotent mutation. Preserve that exact
                    // key/body; delivery evidence remains a separate fact.
                    // Diagnostics keeps one potentially delivered POST per perform,
                    // even though its validated context carries an idempotency key.
                    // Proven local non-delivery still permits its HTTPS fallback.
                    const bool replaySafeRequest = readRequest ||
                        (isMutationContext(context) && !(method == "POST" && path == "/v1/diagnostics"));
                    if (!qtClientApiUdpRequestMayRetryOverHttps(received, replaySafeRequest)) {
                        response.error = unavailableError;
                        return response;
                    }
                    // A short probe says little about UDP availability. Regular
                    // requests may remember TCP after that path proves usable.
                    rememberTcpOnSuccess = !originProbe && received.diagnosticsAvailable;
                    // No response was authenticated. A separately supplied SPKI
                    // may authenticate TCP; never learn trust from this peer.
                    // UDP may have delivered the request even when its response
                    // was lost. Reusing the proof's jti would be a server replay.
                    if (!dpopProof.empty()) {
                        std::optional<std::string> fresh;
                        try {
                            if (context.freshDpopProof) {
                                fresh = context.freshDpopProof(accessToken.empty() ? std::string_view{} :
                                    std::string_view(reinterpret_cast<const char*>(accessToken.data()), accessToken.size()));
                            }
                        } catch (...) { fresh.reset(); }
                        if (!fresh || !isDpopProof(*fresh) || *fresh == dpopProof) {
                            response.error = ClientApiError::TransportFailure;
                            return response;
                        }
                        request.setRawHeader("DPoP", toByteArray(*fresh));
                    }
                    if (control.stopToken.stop_requested() || std::chrono::steady_clock::now() >= absoluteDeadline) {
                        response.error = control.stopToken.stop_requested()
                            ? ClientApiError::Cancelled : ClientApiError::RequestTimeout;
                        return response;
                    }
                    response = HttpResponse{};
                } else {
                    validateUdpResponse(received, response);
                    return response;
                }
            }
        }

        // A fresh manager is essential: switching the proxy on the direct
        // manager could reuse an already established underlay connection.
        std::unique_ptr<QtTunnelBoundProxy> tunnelProxy;
        std::unique_ptr<QNetworkAccessManager> tunnelManager;
        std::unique_ptr<QNetworkAccessManager> pinnedManager;
        auto* requestManager = &manager_;
        if (tunnelRouteRequired_) {
            if (!tunnelRoute_ || isLoopbackHost(url.host())) {
                if (activeTrace_) {
                    activeTrace_->route(!tunnelRoute_ ? ApiRouteOutcome::RequiredMissing :
                        ApiRouteOutcome::RejectedLoopbackOrigin);
                }
                response.error = ClientApiError::TransportFailure;
                return response;
            }
            tunnelProxy = std::make_unique<QtTunnelBoundProxy>(*tunnelRoute_, url, false, 53, absoluteDeadline);
            if (!tunnelProxy->ready()) {
                if (activeTrace_) { activeTrace_->route(ApiRouteOutcome::NativeProxyUnavailable); }
                if (auto probe = takeUdpProbe(true)) return std::move(*probe);
                response.error = ClientApiError::TransportFailure;
                return response;
            }
            if (activeTrace_) { activeTrace_->route(ApiRouteOutcome::BoundProxySelected); }
            tunnelManager = std::make_unique<QNetworkAccessManager>();
            tunnelManager->setProxy(tunnelProxy->proxy());
            tunnelManager->setCookieJar(new RejectingCookieJar(tunnelManager.get()));
            tunnelManager->setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy);
            tunnelManager->setStrictTransportSecurityEnabled(true);
            tunnelManager->setTransferTimeout(std::chrono::milliseconds::zero());
            request.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
            request.setRawHeader("Connection", "close");
            requestManager = tunnelManager.get();
        } else if (activeTrace_) {
            activeTrace_->route(ApiRouteOutcome::Direct);
        }

        // Every secure operation needs a fresh TLS handshake: a certificate
        // may arrive before handshake completion, and encrypted() need not
        // fire on a reused socket. The fresh tunnel manager already provides
        // this boundary; direct CA and SPKI requests require it equally.
        if (secureTransport_ && requestManager == &manager_) {
            pinnedManager = std::make_unique<QNetworkAccessManager>();
            pinnedManager->setCookieJar(new RejectingCookieJar(pinnedManager.get()));
            pinnedManager->setRedirectPolicy(QNetworkRequest::ManualRedirectPolicy);
            pinnedManager->setStrictTransportSecurityEnabled(true);
            pinnedManager->setTransferTimeout(std::chrono::milliseconds::zero());
            requestManager = pinnedManager.get();
        }
        const bool verifySpki = configuration_.trustMode == ClientApiTrustMode::SpkiSha256 ||
            (configuration_.transportMode == ClientApiTransportMode::Http3Udp && !tcpSpki.empty());
        if (verifySpki) {
            // Signed pin authentication replaces public CA/name authority;
            // HTTPS-only origin validation and manual redirects still apply.
            requestManager->setStrictTransportSecurityEnabled(false);
            request.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
            request.setRawHeader("Connection", "close");
        }

        const auto sendBudget = remainingBudget();
        if (control.stopToken.stop_requested() || sendBudget.count() < 1) {
            response.error = control.stopToken.stop_requested()
                ? ClientApiError::Cancelled : ClientApiError::RequestTimeout;
            return response;
        }
        QNetworkReply* reply = nullptr;
        if (method == "GET") {
            reply = requestManager->get(request);
        } else if (method == "POST") {
            reply = requestManager->post(request, body);
        } else if (method == "PATCH") {
            reply = requestManager->sendCustomRequest(request, "PATCH", body);
        } else if (method == "DELETE") {
            reply = requestManager->deleteResource(request);
        }
        if (reply == nullptr) {
            response.error = ClientApiError::TransportFailure;
            return response;
        }

        const auto maximumBody =
            static_cast<qint64>(effectiveResponseLimit);
        reply->setReadBufferSize(maximumBody + 1);
        bool invalidMetadata = false;
        bool bodyTooLarge = false;
        bool timedOut = false;
        bool cancelled = false;
        bool spkiVerified = false;
        bool spkiRejected = false;
        bool tlsIdentityRejected = false;
        bool tlsEstablished = false;
        bool tlsAuthenticated = false;

        const auto validateMetadata = [&] {
            if (!validateResponseMetadata(reply->rawHeaderPairs(), context,
                    effectiveResponseLimit, response)) invalidMetadata = true;
            const QVariant status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute);
            if (tunnelRouteRequired_ && status.isValid() &&
                !detail::hasBoundResponseFraming(status.toInt(), reply->rawHeaderPairs())) {
                invalidMetadata = true;
            }
            if (invalidMetadata && reply->isRunning()) {
                reply->abort();
            }
        };

        const auto drain = [&] {
            while (reply->bytesAvailable() > 0 && !bodyTooLarge) {
                const qint64 remaining =
                    maximumBody - response.body.size();
                const qint64 chunkSize =
                    (std::min)(qint64{16384}, remaining + 1);
                QByteArray chunk = reply->read(chunkSize);
                if (chunk.isEmpty()) {
                    break;
                }
                if (chunk.size() > remaining) {
                    wipe(chunk);
                    bodyTooLarge = true;
                    reply->abort();
                    break;
                }
                response.body.append(chunk);
                wipe(chunk);
            }
        };

        QEventLoop loop;
        QObject::connect(reply, &QNetworkReply::encrypted, &loop,
            [&] {
                tlsEstablished = true;
                if (!verifySpki) tlsAuthenticated = true;
            }, Qt::DirectConnection);
        if (secureTransport_ && !verifySpki) {
            QObject::connect(reply, &QNetworkReply::sslErrors, &loop,
                [&](const QList<QSslError>& errors) { tlsIdentityRejected = !errors.isEmpty(); }, Qt::DirectConnection);
        }
        if (verifySpki) {
            QObject::connect(reply, &QNetworkReply::encrypted, &loop, [&] {
                spkiVerified = certificateMatchesSpki(
                    reply->sslConfiguration().peerCertificate(), tcpSpki);
                tlsAuthenticated |= spkiVerified;
                if (!spkiVerified) {
                    spkiRejected = true;
                    reply->abort();
                }
            }, Qt::DirectConnection);
            QObject::connect(reply, &QNetworkReply::sslErrors, &loop,
                [&](const QList<QSslError>& errors) {
                    const bool acceptable = !errors.isEmpty() &&
                        certificateMatchesSpki(reply->sslConfiguration().peerCertificate(),
                            tcpSpki) &&
                        std::ranges::all_of(errors, [](const QSslError& error) {
                            return isSpkiOverridableCertificateError(error.error());
                        });
                    if (acceptable) {
                        reply->ignoreSslErrors(errors);
                    } else {
                        spkiRejected = true;
                        reply->abort();
                    }
                }, Qt::DirectConnection);
        }
        QTimer deadline;
        deadline.setSingleShot(true);
        deadline.setTimerType(Qt::PreciseTimer);
        std::optional<HttpResponse> udpProbeResponse;
        QTimer cancellationPoll;
        if (control.stopToken.stop_possible() || pendingUdpProbe.valid()) {
            cancellationPoll.setInterval(25);
            QObject::connect(&cancellationPoll, &QTimer::timeout, &loop, [&] {
                if (control.stopToken.stop_requested()) {
                    cancelled = true;
                    reply->abort();
                } else if (auto probe = takeUdpProbe(false)) {
                    udpProbeResponse = std::move(probe);
                    reply->abort();
                }
            });
            cancellationPoll.start();
        }
        QObject::connect(
            reply,
            &QNetworkReply::metaDataChanged,
            &loop,
            validateMetadata);
        QObject::connect(
            reply, &QIODevice::readyRead, &loop, drain);
        QObject::connect(
            reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QObject::connect(
            &deadline,
            &QTimer::timeout,
            &loop,
            [&] {
                timedOut = true;
                reply->abort();
            });
        const auto waitBudget = remainingBudget();
        if (control.stopToken.stop_requested() || waitBudget.count() < 1) {
            cancelled = control.stopToken.stop_requested();
            timedOut = !cancelled;
            reply->abort();
        } else {
            deadline.start(waitBudget);
        }
        validateMetadata();
        drain();
        if (!reply->isFinished()) {
            loop.exec(QEventLoop::ExcludeUserInputEvents);
        }
        deadline.stop();
        cancellationPoll.stop();
        cancelled = cancelled || control.stopToken.stop_requested();
        timedOut = timedOut || std::chrono::steady_clock::now() >= absoluteDeadline;
        validateMetadata();
        drain();

        const QVariant status =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute);
        if (status.isValid()) {
            response.status = status.toInt();
            if (activeTrace_) { activeTrace_->httpStatus(response.status); }
        }
        response.contentType = reply->rawHeader("Content-Type");
        response.entityTag = reply->rawHeader("ETag");

        if (cancelled) {
            response.error = ClientApiError::Cancelled;
        } else if (timedOut || reply->error() == QNetworkReply::TimeoutError) {
            // A request cannot have reached the application before TLS was
            // established. Only this proven pre-delivery timeout may rotate
            // doors; a slow/lost authenticated reply remains ambiguous.
            response.error = secureTransport_ && !tlsEstablished
                ? ClientApiError::TransportFailure : ClientApiError::RequestTimeout;
        } else if (tlsIdentityRejected || spkiRejected) {
            // A refused current handshake does not rule out delivery over an
            // earlier authenticated exchange, including a failed UDP reply.
            response.error = readRequest || (!udpDeliveryPossible && !tlsAuthenticated)
                ? ClientApiError::TlsIntercepted : ClientApiError::RequestTimeout;
        } else if (verifySpki && !spkiVerified) {
            response.error = ClientApiError::TransportFailure;
        } else if (invalidMetadata || bodyTooLarge) {
            response.error = ClientApiError::InvalidResponse;
        } else if (!status.isValid() ||
            response.status < 100 || response.status > 599) {
            response.error = ClientApiError::TransportFailure;
        } else if (response.status != 304 &&
            response.status >= 300 &&
            response.status <= 399) {
            response.error = ClientApiError::InvalidResponse;
        } else if (reply->url() != url) {
            response.error = ClientApiError::InvalidResponse;
        } else if (
            secureTransport_ &&
            !reply
                 ->attribute(
                     QNetworkRequest::ConnectionEncryptedAttribute)
                 .toBool()) {
            response.error = ClientApiError::TransportFailure;
        } else if (
            reply->error() != QNetworkReply::NoError &&
            response.status < 400) {
            response.error = ClientApiError::TransportFailure;
        }

        if (activeTrace_) {
            activeTrace_->transport(static_cast<int>(reply->error()),
                tlsEstablished, tlsIdentityRejected || spkiRejected,
                timedOut || reply->error() == QNetworkReply::TimeoutError);
        }
        delete reply;
        if (originProbe && !cancelled && !usableOriginProbe(response)) {
            if (udpProbeResponse) return std::move(*udpProbeResponse);
            // TCP can refuse immediately. QUIC keeps its own share of the same deadline.
            if (auto probe = takeUdpProbe(true)) return std::move(*probe);
        }
        if (rememberTcpOnSuccess && spkiVerified && response.error == ClientApiError::None && response.status < 500) {
            const auto now = std::chrono::steady_clock::now();
            std::erase_if(udpBlockedUntil_, [now](const auto& entry) { return entry.second <= now; });
            if (udpBlockedUntil_.size() >= 16U) udpBlockedUntil_.erase(udpBlockedUntil_.begin());
            udpBlockedUntil_[originKey] = now + std::chrono::seconds(120);
        } else if (udpRecentlyBlocked && response.error != ClientApiError::Cancelled &&
            (response.error != ClientApiError::None || response.status >= 500)) {
            udpBlockedUntil_.erase(originKey);
        }
        return response;
    }

    [[nodiscard]] bool validateResponseMetadata(
        const QList<QPair<QByteArray, QByteArray>>& headers,
        const ClientRequestContext& context, const std::size_t maximumBody,
        HttpResponse& response) const
    {
        std::size_t bytes = 0, contentTypes = 0, entityTags = 0, requestIds = 0, lengths = 0, retryAfters = 0,
            provisioningReasons = 0, dates = 0;
        QByteArray retryAfter;
        for (const auto& [name, value] : headers) {
            bytes += static_cast<std::size_t>(name.size() + value.size());
            if (bytes > configuration_.maximumResponseHeaderBytes) return false;
            if (name.compare("Content-Type", Qt::CaseInsensitive) == 0) { ++contentTypes; response.contentType = value; }
            else if (name.compare("ETag", Qt::CaseInsensitive) == 0) { ++entityTags; response.entityTag = value; }
            else if (name.compare("X-RB-Provisioning-Reason", Qt::CaseInsensitive) == 0) {
                ++provisioningReasons;
                if (value.size() > 64 || value.isEmpty() ||
                    !std::ranges::all_of(value, [](char c) {
                        return (c >= 'a' && c <= 'z') || c == '_'; })) return false;
                response.provisioningReason = value;
            }
            else if (name.compare("Date", Qt::CaseInsensitive) == 0) {
                ++dates;
                auto date = httpDate(value);
                if (!date.isValid() && value.size() <= 64)
                    date = QDateTime::fromString(QString::fromLatin1(value), Qt::RFC2822Date);
                // Compatible operators may omit or rewrite this optional
                // HTTP field. An unusable/ambiguous Date cannot invalidate a
                // profile/catalog response; retain the bounded legacy lease.
                response.serverTimeUnixSeconds = dates == 1U && date.isValid() && date.toSecsSinceEpoch() > 0
                    ? date.toSecsSinceEpoch() : 0;
            }
            else if (name.compare("Retry-After", Qt::CaseInsensitive) == 0) {
                ++retryAfters;
                retryAfter = value;
            }
            else if (name.compare("X-Request-ID", Qt::CaseInsensitive) == 0) {
                ++requestIds;
                if (value != toByteArray(context.requestId)) return false;
            } else if (name.compare("Content-Length", Qt::CaseInsensitive) == 0) {
                ++lengths;
                bool converted = false;
                const auto length = value.toLongLong(&converted);
                if (!converted || length < 0 || static_cast<std::uint64_t>(length) > maximumBody) return false;
                response.declaredBodyLength = static_cast<std::uint64_t>(length);
            }
        }
        // Optional scheduling metadata never hides the HTTP status or a bound
        // problem response. Ambiguous duplicates are ignored as a whole.
        response.retryAfter = retryAfters == 1U
            ? retryAfterDelay(retryAfter, response.serverTimeUnixSeconds) : std::nullopt;
        return contentTypes <= 1U && entityTags <= 1U && requestIds <= 1U && lengths <= 1U &&
            provisioningReasons <= 1U;
    }

    [[nodiscard]] ClientApiError problemError(
        const HttpResponse& response,
        const ClientRequestContext& context,
        std::string* const problemCode = nullptr) const
    {
        // A trusted reverse proxy need not speak the application problem
        // schema. Infrastructure failures remain retryable with HTML, plain
        // text or no body. Structured semantic refusals still require their
        // exact request binding and are never hidden by another origin.
        if (normalizedContentType(response.contentType) != "application/problem+json" || response.body.isEmpty()) {
            if (response.status == 429) return ClientApiError::RateLimited;
            if (response.status >= 500 && response.status <= 599) return ClientApiError::ServerUnavailable;
        }
        if (response.status < 400 || response.status > 599 ||
            normalizedContentType(response.contentType) !=
                "application/problem+json" ||
            response.body.isEmpty() ||
            static_cast<std::size_t>(response.body.size()) >
                configuration_.maximumErrorResponseBytes) {
            return ClientApiError::InvalidResponse;
        }
        auto document =
            parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document || !hasProblemKeys(*document)) {
            return ClientApiError::InvalidResponse;
        }

        std::string type;
        std::string title;
        std::string code;
        std::string requestId;
        const auto status = document->find("status");
        if (!readString(*document, "type", 1U, 2048U, type) ||
            !readString(
                *document,
                "title",
                1U,
                MaximumProblemTitleSize,
                title) ||
            status == document->end() ||
            !status->is_number_integer() ||
            status->get<int>() != response.status ||
            !readString(*document, "code", 2U, 64U, code) ||
            !isToken(code, 2U, 64U, "_") ||
            !readString(
                *document,
                "request_id",
                36U,
                36U,
                requestId) ||
            requestId != context.requestId) {
            return ClientApiError::InvalidResponse;
        }
        for (const auto name : {"retry_after_sec", "retry_after_seconds", "retry_after"}) if (document->contains(name)) {
            const auto& retry = document->at(name);
            if (!retry.is_number_unsigned() ||
                retry.get<std::uint64_t>() > 86400U) {
                return ClientApiError::InvalidResponse;
            }
        }
        if (problemCode) *problemCode = code;
        const auto error = mapProblemCode(code, response.status);
        // A trusted, request-bound permanent refusal must never enter the
        // background provisioning loop, even if the compatible body says 503.
        if (response.status == 503 || response.status == 409 || response.status == 403) {
            if (response.provisioningReason == "subscription_inactive") return ClientApiError::SubscriptionInactive;
            if (response.provisioningReason == "plan_quota_exhausted") return ClientApiError::PlanQuotaExhausted;
            if (response.provisioningReason == "no_routes") return ClientApiError::NoRoutes;
        }
        return error;
    }

    [[nodiscard]] std::optional<std::pair<std::string, std::string>>
    parseOperation(
        const HttpResponse& response,
        const bool requireCompleted) const
    {
        if (normalizedContentType(response.contentType) !=
            "application/json") {
            return std::nullopt;
        }
        auto document =
            parseJson(response.body, configuration_.maximumJsonDepth);
        if (!document ||
            !hasRequiredKeys(*document, {"operation_id", "state"})) {
            return std::nullopt;
        }
        std::string operationId;
        std::string state;
        if (!readString(
                *document,
                "operation_id",
                36U,
                36U,
                operationId) ||
            !profile::storage::isCanonicalUuid(operationId) ||
            !readString(*document, "state", 7U, 9U, state)) {
            return std::nullopt;
        }
        const bool validState =
            requireCompleted
            ? state == "completed"
            : state == "accepted" || state == "running" ||
                state == "completed";
        if (!validState) {
            return std::nullopt;
        }
        return std::pair{
            std::move(operationId), std::move(state)};
    }

    QtNetworkClientApiConfiguration configuration_;
    ClientApiRequestControl operationControl_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> udpBlockedUntil_;
    const ClientApiTrustMode compiledTrustMode_;
    const std::string compiledCaPem_;
    const std::string compiledLeafPin_;
    const std::string compiledSpkiPin_;
    QUrl baseUrl_;
    bool secureTransport_{true};
    QList<QSslCertificate> pinnedRoots_;
    bool tunnelRouteRequired_{false};
    std::optional<agent::LocalAgentTunnelRoute> tunnelRoute_;
    ApiRequestTrace* activeTrace_{nullptr};
    QNetworkAccessManager manager_;
};

QtNetworkClientApi::QtNetworkClientApi(
    QtNetworkClientApiConfiguration configuration)
    : impl_(std::make_unique<Impl>(std::move(configuration)))
{
}

QtNetworkClientApi::~QtNetworkClientApi() = default;

ClientApiResult<bool> QtNetworkClientApi::probeOrigin(const ClientRequestContext& context)
{
    return impl_->diagnosed(ApiOperation::OriginProbe, [&] { return impl_->probeOrigin(context); });
}

bool QtNetworkClientApi::setTunnelRoute(const bool required,
    std::optional<agent::LocalAgentTunnelRoute> route)
{
    return impl_->setTunnelRoute(required, std::move(route));
}

bool QtNetworkClientApi::setOrigin(const std::string_view origin)
{
    return impl_->setOrigin(origin);
}

bool QtNetworkClientApi::setSignedOrigin(const std::string_view origin,
    const std::string_view spkiPin)
{
    return impl_->setSignedOrigin(origin, spkiPin);
}

ClientApiResult<SignedResourceResponse> QtNetworkClientApi::fetchSignedResource(
    const ClientRequestContext& context, const ClientSignedResource resource,
    const std::string_view deviceId, const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof, const std::string_view etag,
    const std::string_view locale)
{
    return impl_->diagnosed(ApiOperation::SignedMetadata, [&] {
        return impl_->fetchSignedResource(context, resource, deviceId,
            accessToken, dpopProof, etag, locale);
    });
}

ClientApiResult<DiagnosticsSubmitResponse> QtNetworkClientApi::submitDiagnostics(
    const ClientRequestContext& context, const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken, const std::string_view dpopProof,
    const std::string_view canonicalPackage, const ClientApiRequestControl& control)
{
    return impl_->diagnosed(ApiOperation::DiagnosticsSubmit, [&] {
        return impl_->submitDiagnostics(context, deviceId, accessToken,
            dpopProof, canonicalPackage, control);
    });
}

ClientApiResult<SignedResourceResponse> QtNetworkClientApi::renameAccountDevice(
    const ClientRequestContext& context,
    const std::string_view targetId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof,
    const std::string_view canonicalNameJson)
{
    return impl_->diagnosed(ApiOperation::AccountDeviceRename, [&] {
        return impl_->renameAccountDevice(context, targetId, accessToken,
            dpopProof, canonicalNameJson);
    });
}

ClientApiResult<SignedResourceResponse> QtNetworkClientApi::revokeAccountDevice(
    const ClientRequestContext& context,
    const std::string_view targetId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::AccountDeviceRevoke, [&] {
        return impl_->revokeAccountDevice(context, targetId, accessToken,
            dpopProof);
    });
}

ClientApiResult<CatalogFetchResponse>
QtNetworkClientApi::fetchCatalog(
    const ClientRequestContext& context)
{
    return impl_->diagnosed(ApiOperation::Catalog, [&] { return impl_->fetchCatalog(context); });
}

bool QtNetworkClientApi::setProfileBootContext(const std::string_view bootId,
    const std::optional<std::uint64_t> elapsedMilliseconds)
{
    return impl_->setProfileBootContext(bootId, elapsedMilliseconds);
}

void QtNetworkClientApi::setOperationControl(ClientApiRequestControl control)
{
    impl_->setOperationControl(std::move(control));
}

ClientApiResult<EnrollmentChallenge>
QtNetworkClientApi::createEnrollmentChallenge(
    const ClientRequestContext& context,
    const EnrollmentChallengeRequest& request)
{
    return impl_->diagnosed(ApiOperation::EnrollmentChallenge,
        [&] { return impl_->createEnrollmentChallenge(context, request); });
}

ClientApiResult<EnrollmentCompletion>
QtNetworkClientApi::completeEnrollment(
    const ClientRequestContext& context,
    const std::string_view challengeId,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::EnrollmentCompletion,
        [&] { return impl_->completeEnrollment(context, challengeId, dpopProof); });
}

ClientApiResult<PairingClaimResponse> QtNetworkClientApi::claimPairing(
    const ClientRequestContext& context,
    const PairingClaimRequest& request,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::PairingClaim, [&] {
        return impl_->claimPairing(context, request, dpopProof);
    });
}

ClientApiResult<PairingStatusResponse> QtNetworkClientApi::fetchPairingStatus(
    const ClientRequestContext& context,
    const std::string_view pairingId,
    const std::string_view dpopProof,
    const std::string_view etag)
{
    return impl_->diagnosed(ApiOperation::PairingStatus, [&] {
        return impl_->fetchPairingStatus(context, pairingId, dpopProof, etag);
    });
}

ClientApiResult<PairingCompletion> QtNetworkClientApi::completePairing(
    const ClientRequestContext& context,
    const std::string_view pairingId,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::PairingCompletion, [&] {
        return impl_->completePairing(context, pairingId, dpopProof);
    });
}

ClientApiResult<SessionTokens> QtNetworkClientApi::refreshSession(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> refreshCredential,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::SessionRefresh,
        [&] { return impl_->refreshSession(context, deviceId, refreshCredential, dpopProof); });
}

ClientApiResult<ProfileFetchResponse>
QtNetworkClientApi::fetchProfile(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof,
    const std::string_view etag)
{
    return impl_->diagnosed(ApiOperation::ProfileFetch,
        [&] { return impl_->fetchProfile(context, deviceId, accessToken, dpopProof, etag); });
}

ClientApiResult<ReconcileResponse>
QtNetworkClientApi::reconcileProfile(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::string_view profileId,
    const ReconcileReason reason,
    const std::uint64_t lastAcceptedVersion,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::ProfileReconcile, [&] {
        return impl_->reconcileProfile(context, deviceId, profileId, reason,
            lastAcceptedVersion, accessToken, dpopProof);
    });
}

ClientApiResult<RevokeResponse> QtNetworkClientApi::revokeDevice(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::DeviceRevoke,
        [&] { return impl_->revokeDevice(context, deviceId, accessToken, dpopProof); });
}

ClientApiResult<SubscriptionStatus> QtNetworkClientApi::fetchSubscription(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::SubscriptionFetch,
        [&] { return impl_->fetchSubscription(context, deviceId, accessToken, dpopProof); });
}

ClientApiResult<LocalNetworks> QtNetworkClientApi::localNetworks(
    const ClientRequestContext& context, const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken, const std::string_view proof,
    const LocalNetworkCommand& command)
{
    return impl_->diagnosed(ApiOperation::LocalNetworks,[&] {
        return impl_->localNetworks(context,deviceId,accessToken,proof,command);
    });
}

ClientApiResult<DeviceExits> QtNetworkClientApi::fetchExits(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::ExitsFetch,
        [&] { return impl_->fetchExits(context, deviceId, accessToken, dpopProof); });
}

ClientApiResult<DeviceExits> QtNetworkClientApi::selectExit(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof,
    const std::string_view exitCode)
{
    return impl_->diagnosed(ApiOperation::ExitSelect, [&] {
        return impl_->selectExit(context, deviceId, accessToken, dpopProof, exitCode);
    });
}

ClientApiResult<EntryControlDiscovery> QtNetworkClientApi::fetchEntryControl(
    const ClientRequestContext& context,
    const std::string_view deviceId,
    const std::span<const std::uint8_t> accessToken,
    const std::string_view dpopProof)
{
    return impl_->diagnosed(ApiOperation::ExitsFetch,
        [&] { return impl_->fetchEntryControl(context, deviceId, accessToken, dpopProof); });
}

ClientApiResult<DeviceExits> QtNetworkClientApi::entryControlExits(
    const EntryControlDiscovery& discovery,
    const std::optional<std::string_view> exitCode)
{
    return impl_->entryControlExits(discovery, exitCode);
}

} // namespace devour::client
