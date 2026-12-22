#include "client/QtClientApiUdpTransport.h"
#include "client/QtNetworkClientApi.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QTemporaryDir>

#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

namespace {
using namespace devour::client;
using Json = nlohmann::json;
constexpr auto RequestId = "11111111-1111-4111-8111-111111111111";
constexpr auto DeviceId = "22222222-2222-4222-8222-222222222222";
constexpr auto ProfileId = "33333333-3333-4333-8333-333333333333";
constexpr auto LeafSha256 = "7d5f556d835a09c15235ff12291746169e1853d1bb7bb0a5584bd7b7070ae648";
constexpr auto SpkiSha256 = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

void expect(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }

std::string header(const Json& request, const std::string& wanted)
{
    for (const auto& item : request.at("headers")) {
        const auto name = QByteArray::fromStdString(item.at("name").get<std::string>());
        if (name.compare(wanted.c_str(), Qt::CaseInsensitive) == 0) return item.at("value").get<std::string>();
    }
    return {};
}

QtClientApiUdpConfiguration helper()
{
    const auto path = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile file(path);
    expect(file.open(QIODevice::ReadOnly), "cannot read synthetic executable");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    expect(hash.addData(&file), "cannot hash synthetic executable");
    return {std::filesystem::path(path.toStdWString()).make_preferred(), hash.result().toHex().toStdString()};
}

QByteArray publicCa()
{
    static const QByteArray value = [] {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
        EVP_PKEY* raw = nullptr;
        expect(context && EVP_PKEY_keygen_init(context.get()) == 1 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(), NID_X9_62_prime256v1) == 1 && EVP_PKEY_keygen(context.get(), &raw) == 1,
            "synthetic public CA key setup failed");
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(raw, EVP_PKEY_free);
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        expect(cert && X509_set_version(cert.get(), 2) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) && X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) &&
            X509_set_pubkey(cert.get(), key.get()) == 1, "synthetic public CA setup failed");
        const auto subject = X509_get_subject_name(cert.get());
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> constraint(
            X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, const_cast<char*>("critical,CA:TRUE")), X509_EXTENSION_free);
        expect(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("Synthetic UDP transport test"), -1, -1, 0) == 1 &&
            X509_set_issuer_name(cert.get(), subject) == 1 && constraint && X509_add_ext(cert.get(), constraint.get(), -1) == 1 &&
            X509_sign(cert.get(), key.get(), EVP_sha256()) > 0,
            "synthetic public CA signing failed");
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
        expect(bio && PEM_write_bio_X509(bio.get(), cert.get()) == 1, "synthetic public CA encoding failed");
        char* bytes = nullptr; const auto size = BIO_get_mem_data(bio.get(), &bytes);
        return QByteArray(bytes, size);
    }();
    return value;
}

QtClientApiUdpRequest request(const QByteArray& mode = "echo")
{
    return {.method = "POST", .url = QUrl("https://1.1.1.1:8443/v1/profile"),
        .headers = {{"X-Test-Mode", mode}, {"X-Request-ID", RequestId}, {"DPoP", "synthetic-proof"}},
        .body = "synthetic-request-body", .trustedCaPem = publicCa(), .deadline = std::chrono::seconds(5)};
}
void refused(const QByteArray& mode, QtClientApiUdpError error)
{
    const auto result = performQtClientApiUdpRequest(helper(), request(mode));
    if (result.error != error || !result.body.isEmpty()) {
        throw std::runtime_error("helper rejection mismatch mode=" + mode.toStdString() +
            " expected=" + std::to_string(static_cast<int>(error)) +
            " actual=" + std::to_string(static_cast<int>(result.error)) +
            " body_bytes=" + std::to_string(result.body.size()));
    }
}
QtNetworkClientApiConfiguration apiConfiguration()
{
    const auto binary = helper();
    return {.baseUrl = "https://1.1.1.1:8443", .trustedCaPem = publicCa().toStdString(), .requestDeadline = std::chrono::seconds(5),
        .transportMode = ClientApiTransportMode::Http3Udp, .udpHelperPath = binary.helperPath, .udpHelperExpectedSha256 = binary.expectedSha256};
}
std::span<const std::uint8_t> token()
{
    static const std::string value = "synthetic-access-token-000000000000000000";
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
std::string proof() { return std::string(24, 'a') + "." + std::string(24, 'b') + "." + std::string(64, 'c'); }

void exactRequestSchema(Json echoed, const bool leafPin, const int expectedSchema = 3, const bool spkiPin = false)
{
    echoed.erase("environment_clean");
    echoed.erase("binary_write_blocked");
    expect(echoed.size() == (expectedSchema == 1 ? 10U : 12U), "helper request field count changed");
    for (const auto name : {"schema", "method", "url", "headers", "body_base64", "ca_pem", "timeout_ms",
        "max_response_body_bytes", "max_response_header_bytes", "route"})
        expect(echoed.contains(name), "required helper request field absent");
    expect(echoed["schema"] == expectedSchema, "helper request schema changed");
    if (expectedSchema == 1) {
        expect(!echoed.contains("trust_mode") && !echoed.contains("leaf_sha256") && !echoed.contains("spki_sha256") &&
            echoed["ca_pem"] == publicCa().toStdString(),
            "legacy CA request changed");
    } else if (spkiPin) {
        expect(echoed["trust_mode"] == "spki_sha256" && echoed["spki_sha256"] == SpkiSha256 &&
            !echoed.contains("leaf_sha256") && echoed["ca_pem"] == "", "explicit SPKI trust changed");
    } else if (leafPin) {
        expect(echoed["trust_mode"] == "leaf_sha256" && echoed["leaf_sha256"] == LeafSha256 &&
            !echoed.contains("spki_sha256") && echoed["ca_pem"] == "",
            "explicit leaf trust changed");
    } else {
        expect(echoed["trust_mode"] == "ca" && echoed["leaf_sha256"] == "" && !echoed.contains("spki_sha256") &&
            echoed["ca_pem"] == publicCa().toStdString(),
            "explicit CA trust changed");
    }
}

void exactRoundtrip()
{
    const auto result = performQtClientApiUdpRequest(helper(), request());
    expect(result.error == QtClientApiUdpError::None && result.status == 200, "synthetic helper was not accepted");
    expect(!result.diagnosticsAvailable, "legacy schema1 response unexpectedly has UDP diagnostics");
    const auto echoed = Json::parse(result.body.constData());
    exactRequestSchema(echoed, false);
    expect(echoed["url"] == "https://1.1.1.1:8443/v1/profile" && echoed["method"] == "POST" &&
        echoed["body_base64"] == QByteArray("synthetic-request-body").toBase64().toStdString() &&
        echoed["route"].is_null() && header(echoed, "DPoP") == "synthetic-proof", "logical request changed");
    expect(echoed["binary_write_blocked"] == true, "executable write protection not retained while running");
}
void schema2DiagnosticsRoundtrip()
{
    const auto result = performQtClientApiUdpRequest(helper(), request("schema2"));
    expect(result.error == QtClientApiUdpError::None && result.status == 200, "schema2 helper response was not accepted");
    expect(result.diagnosticsAvailable && result.diagnostics.sentDatagrams == 3 &&
            result.diagnostics.writeAttempts == 4 && result.diagnostics.writeErrors == 1 &&
            result.diagnostics.rawReceivedDatagrams == 2 &&
            result.diagnostics.acceptedDatagrams == 1 && result.diagnostics.rejectedPeerDatagrams == 1 &&
            result.diagnostics.firstSentMilliseconds == 1 && result.diagnostics.firstRawReceivedMilliseconds == 2 &&
            result.diagnostics.firstAcceptedMilliseconds == 3 && result.diagnostics.socketMode == 2 &&
            result.diagnostics.failureStage == 0,
        "schema2 UDP diagnostics were not decoded exactly");
    const auto failed = performQtClientApiUdpRequest(helper(), request("schema2-error"));
    expect(failed.error == QtClientApiUdpError::Unavailable && failed.diagnosticsAvailable && failed.diagnostics.failureStage == 4 &&
            failed.diagnostics.sentDatagrams == 3 && failed.diagnostics.writeErrors == 1,
        "schema2 failure diagnostics were lost");
}
void deliveryEvidenceDistinguishesBlockedUdpFromSlowServer()
{
    const auto blocked = performQtClientApiUdpRequest(helper(), request("schema2-blocked"));
    const auto slow = performQtClientApiUdpRequest(helper(), request("schema2-slow-server"));
    expect(qtClientApiUdpRequestKnownNotDelivered(blocked) && blocked.diagnostics.sentDatagrams == 7U,
        "blocked QUIC handshake with sent packets could not use safe TCP fallback");
    expect(!qtClientApiUdpRequestKnownNotDelivered(slow), "slow authenticated UDP request was declared undelivered");
    QtClientApiUdpResponse unknown;
    unknown.localFailure = QtClientApiUdpLocalFailure::Deadline;
    expect(!qtClientApiUdpRequestKnownNotDelivered(unknown), "helper timeout without diagnostics proved non-delivery");
    unknown.localFailure = QtClientApiUdpLocalFailure::HelperIo;
    expect(!qtClientApiUdpRequestKnownNotDelivered(unknown), "lost helper output proved non-delivery");
    unknown.localFailure = QtClientApiUdpLocalFailure::HelperPreExecutionIo;
    constexpr std::uint32_t accessDenied = 5U;
    unknown.nativeError = accessDenied;
    expect(qtClientApiUdpRequestKnownNotDelivered(unknown) && unknown.nativeError == accessDenied,
        "pipe/job refusal before helper execution prevented safe HTTPS fallback or lost native error");
    auto moved = std::move(unknown);
    expect(qtClientApiUdpRequestKnownNotDelivered(moved) && moved.nativeError == accessDenied,
        "pre-execution delivery evidence/native error was lost while handing off the response");
    unknown = std::move(moved);
    unknown.localFailure = QtClientApiUdpLocalFailure::HelperMissing;
    expect(qtClientApiUdpRequestKnownNotDelivered(unknown), "pre-launch admission failure became ambiguous delivery");
}
#ifdef _WIN32
void validHelperAbortPreservesCauseAndSafeRetryPolicy()
{
    auto value = request("local-abort");
    value.deadline = std::chrono::seconds(3);
    const auto started = std::chrono::steady_clock::now();
    auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::Unavailable &&
        result.localFailure == QtClientApiUdpLocalFailure::HelperExited &&
        result.nativeError == ERROR_PROCESS_ABORTED && result.helperExitCode == 0xE0000107U &&
        result.body.isEmpty() && !result.diagnosticsAvailable &&
        std::chrono::steady_clock::now() - started < std::chrono::seconds(2),
        "valid helper abort lost its exit cause or consumed the original request deadline");
    expect(!qtClientApiUdpRequestKnownNotDelivered(result),
        "started helper abort falsely proved that HTTP was never delivered");
    expect(qtClientApiUdpRequestMayRetryOverHttps(result, true) &&
        !qtClientApiUdpRequestMayRetryOverHttps(result, false),
        "valid helper abort did not distinguish replay-safe HTTPS retry from an unsafe replay");
    QtClientApiUdpResponse moved(std::move(result));
    result = std::move(moved);
    expect(result.helperExitCode == 0xE0000107U && result.nativeError == ERROR_PROCESS_ABORTED &&
        qtClientApiUdpRequestMayRetryOverHttps(result, true),
        "helper abort exit diagnostic or retry policy was lost during response handoff");
    result.localFailure = QtClientApiUdpLocalFailure::HelperIo;
    expect(qtClientApiUdpRequestMayRetryOverHttps(result, true) && !qtClientApiUdpRequestMayRetryOverHttps(result, false),
        "lost helper stream did not distinguish replay safety from proven non-delivery");
    result.localFailure = QtClientApiUdpLocalFailure::Deadline;
    expect(qtClientApiUdpRequestMayRetryOverHttps(result, true) && !qtClientApiUdpRequestMayRetryOverHttps(result, false),
        "helper deadline did not permit a replay-safe retry within the caller's remaining budget");
    expect(performQtClientApiUdpRequest(helper(), request()).error == QtClientApiUdpError::None,
        "aborted valid helper poisoned the next operation's process slot");

    QtNetworkClientApi api(apiConfiguration());
    expect(api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"local-abort\"").error ==
        ClientApiError::TransportFailure,
        "local process abort without independently trusted HTTPS was mislabeled as an elapsed API timeout");
}
#endif
void unavailableUdpPreservesHelperCauseAndReplaySafety()
{
    auto intercepted = performQtClientApiUdpRequest(helper(), request("schema2-tls-intercepted"));
    expect(intercepted.error == QtClientApiUdpError::Unavailable &&
        intercepted.helperError == QtClientApiUdpHelperError::TlsVerification &&
        intercepted.diagnosticsAvailable && intercepted.diagnostics.acceptedDatagrams == 3U &&
        intercepted.diagnostics.failureStage == 4U && !qtClientApiUdpRequestKnownNotDelivered(intercepted) &&
        qtClientApiUdpRequestMayRetryOverHttps(intercepted, true) && !qtClientApiUdpRequestMayRetryOverHttps(intercepted, false),
        "accepted QUIC datagrams followed by TLS failure lost the cause or prevented replay-safe HTTPS");
    QtClientApiUdpResponse moved(std::move(intercepted));
    intercepted = std::move(moved);
    expect(intercepted.helperError == QtClientApiUdpHelperError::TlsVerification,
        "helper error_code was lost during response handoff");
    intercepted.diagnostics.failureStage = 3U;
    expect(qtClientApiUdpRequestKnownNotDelivered(intercepted),
        "a proved TLS Dial refusal was mistaken for a possibly delivered request");
    constexpr std::array<std::pair<const char*, QtClientApiUdpHelperError>, 13> cases{{
        {"invalid_request", QtClientApiUdpHelperError::InvalidRequest}, {"invalid_url", QtClientApiUdpHelperError::InvalidUrl},
        {"invalid_headers", QtClientApiUdpHelperError::InvalidHeaders}, {"invalid_ca", QtClientApiUdpHelperError::InvalidCa},
        {"route_unavailable", QtClientApiUdpHelperError::RouteUnavailable}, {"unsupported_route", QtClientApiUdpHelperError::UnsupportedRoute},
        {"deadline", QtClientApiUdpHelperError::Deadline}, {"tls_verification", QtClientApiUdpHelperError::TlsVerification},
        {"http3_unavailable", QtClientApiUdpHelperError::Http3Unavailable}, {"response_too_large", QtClientApiUdpHelperError::ResponseTooLarge},
        {"redirect_rejected", QtClientApiUdpHelperError::RedirectRejected}, {"cancelled", QtClientApiUdpHelperError::Cancelled},
        {"internal", QtClientApiUdpHelperError::Internal}}};
    for (const auto& [code, expected] : cases) {
        const auto result = performQtClientApiUdpRequest(helper(), request(QByteArray("helper-error-") + code));
        const auto error = expected == QtClientApiUdpHelperError::Cancelled ? QtClientApiUdpError::Cancelled :
            expected == QtClientApiUdpHelperError::ResponseTooLarge || expected == QtClientApiUdpHelperError::RedirectRejected
                ? QtClientApiUdpError::InvalidResponse : QtClientApiUdpError::Unavailable;
        expect(result.helperError == expected && result.error == error &&
            qtClientApiUdpRequestMayRetryOverHttps(result, true) == (error == QtClientApiUdpError::Unavailable) &&
            !qtClientApiUdpRequestMayRetryOverHttps(result, false),
            "helper cause mapping changed retry safety or allowed cancelled/invalid-response fallback");
    }
}
void diagnosticsOneAttemptContextPreservesDeliveryEvidenceFallback()
{
    // A diagnostics caller supplies replaySafe=false even with a validated
    // idempotency key. Post-execution uncertainty never proves non-delivery.
    for (const auto failure : {QtClientApiUdpLocalFailure::HelperExited,
            QtClientApiUdpLocalFailure::HelperIo, QtClientApiUdpLocalFailure::Deadline}) {
        QtClientApiUdpResponse response; response.error = QtClientApiUdpError::Unavailable;
        response.localFailure = failure;
        expect(!qtClientApiUdpRequestKnownNotDelivered(response) && !qtClientApiUdpRequestMayRetryOverHttps(response, false),
            "one-attempt diagnostics replayed an ambiguously delivered helper result");
        expect(qtClientApiUdpRequestMayRetryOverHttps(response, true),
            "GET/keyed main mutation lost its existing replay-safe fallback");
    }
    for (const auto failure : {QtClientApiUdpLocalFailure::HelperMissing,
            QtClientApiUdpLocalFailure::HelperStart, QtClientApiUdpLocalFailure::HelperPreExecutionIo}) {
        QtClientApiUdpResponse response; response.error = QtClientApiUdpError::Unavailable;
        response.localFailure = failure;
        expect(qtClientApiUdpRequestKnownNotDelivered(response) && qtClientApiUdpRequestMayRetryOverHttps(response, false),
            "one-attempt diagnostics lost known-not-delivered local HTTPS fallback");
    }
}
void oldHelperFallbackRoundtrip()
{
    auto result = performQtClientApiUdpRequest(helper(), request("old-helper"));
    expect(result.error == QtClientApiUdpError::None && result.status == 200 && !result.diagnosticsAvailable,
        "old schema1 CA helper fallback failed");
    exactRequestSchema(Json::parse(result.body.constData()), false, 1);
    auto value = request("old-helper");
    value.trustedCaPem.clear();
    value.trustMode = ClientApiTrustMode::LeafSha256;
    value.leafCertificateSha256 = LeafSha256;
    result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::None && result.status == 200 && !result.diagnosticsAvailable,
        "old schema2 leaf helper fallback failed");
    exactRequestSchema(Json::parse(result.body.constData()), true, 2);
}
void noLegacyFallbackAfterRouteError()
{
    const auto result = performQtClientApiUdpRequest(helper(), request("old-helper-route-error"));
    expect(result.error == QtClientApiUdpError::Unavailable && result.body.isEmpty() && !result.diagnosticsAvailable,
        "non-invalid_request helper error retried with legacy schema");
}
void cancellationAndAbsoluteDeadlineBeforeHelper()
{
    auto configuration = helper();
    configuration.expectedSha256[0] = configuration.expectedSha256[0] == 'a' ? 'b' : 'a';
    std::stop_source stop;
    stop.request_stop();
    auto value = request();
    value.stopToken = stop.get_token();
    expect(performQtClientApiUdpRequest(configuration, value).error == QtClientApiUdpError::Cancelled,
        "pre-cancelled UDP request reached executable validation");
    value = request();
    value.absoluteDeadline = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
    expect(performQtClientApiUdpRequest(configuration, value).error == QtClientApiUdpError::Unavailable,
        "expired absolute UDP deadline reached executable validation");
}
void diagnosticsPostDisablesLegacyRetry()
{
    auto value = request("old-helper");
    value.url = QUrl("https://1.1.1.1:8443/v1/diagnostics");
    value.allowLegacySchemaRetry = false;
    const auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::Unavailable && result.legacyInvalidRequest && result.body.isEmpty(),
        "diagnostics POST retried an old UDP helper schema");
}
void originalDeadlineSurvivesLegacyRetryDelay()
{
    auto value = request("old-helper-delay");
    value.deadline = std::chrono::milliseconds(350);
    const auto began = std::chrono::steady_clock::now();
    const auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::Unavailable && result.body.isEmpty() &&
            std::chrono::steady_clock::now() - began < std::chrono::seconds(2),
        "legacy retry received a reanchored UDP deadline");
}
void cancellationDuringHelperWaitIsBounded()
{
    std::stop_source stop;
    auto value = request("deadline");
    value.deadline = std::chrono::seconds(5);
    value.stopToken = stop.get_token();
    QtClientApiUdpResponse result;
    std::thread worker([&] { result = performQtClientApiUdpRequest(helper(), value); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const auto began = std::chrono::steady_clock::now();
    stop.request_stop();
    worker.join();
    expect(result.error == QtClientApiUdpError::Cancelled &&
            std::chrono::steady_clock::now() - began < std::chrono::seconds(2),
        "UDP cancellation waited for the helper deadline");
}
void activeOperationBlocksConcurrentAdmission()
{
    QtClientApiUdpResponse first;
    std::thread worker([&] {
        auto value = request("deadline");
        value.deadline = std::chrono::milliseconds(800);
        first = performQtClientApiUdpRequest(helper(), value);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const auto began = std::chrono::steady_clock::now();
    const auto second = performQtClientApiUdpRequest(helper(), request());
    worker.join();
    expect(second.error == QtClientApiUdpError::Unavailable && second.body.isEmpty() &&
            std::chrono::steady_clock::now() - began < std::chrono::seconds(1),
        "concurrent UDP request bypassed the single active operation slot");
    expect(first.error == QtClientApiUdpError::Unavailable, "synthetic long helper did not time out");
}
void leafPinRoundtrip()
{
    auto value = request();
    value.trustedCaPem.clear();
    value.trustMode = ClientApiTrustMode::LeafSha256;
    value.leafCertificateSha256 = LeafSha256;
    value.route = devour::agent::LocalAgentTunnelRoute{{ProfileId, DeviceId, 7, "44444444-4444-4444-8444-444444444444"},
        12345, {"10.8.0.2", "fd00::2"}, {"10.8.0.1"}};
    const auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::None && result.status == 200, "valid leaf-pin request rejected");
    const auto echoed = Json::parse(result.body.constData());
    exactRequestSchema(echoed, true);
    expect(echoed["route"] == Json{{"interface_id", 12345}, {"source_addresses", {"10.8.0.2", "fd00::2"}}} &&
        header(echoed, "DPoP") == "synthetic-proof" && echoed["environment_clean"] == true && echoed["binary_write_blocked"] == true,
        "leaf-pin mode changed routing, proof or process isolation");
}
void spkiPinRoundtripAndNoLegacyFallback()
{
    auto value = request();
    value.trustedCaPem.clear();
    value.trustMode = ClientApiTrustMode::SpkiSha256;
    value.spkiSha256 = SpkiSha256;
    value.route = devour::agent::LocalAgentTunnelRoute{{ProfileId, DeviceId, 7, "44444444-4444-4444-8444-444444444444"},
        12345, {"10.8.0.2", "fd00::2"}, {"10.8.0.1"}};
    const auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::None && result.status == 200, "valid SPKI request rejected");
    const auto echoed = Json::parse(result.body.constData());
    exactRequestSchema(echoed, false, 3, true);
    expect(echoed["route"] == Json{{"interface_id", 12345}, {"source_addresses", {"10.8.0.2", "fd00::2"}}} &&
        header(echoed, "DPoP") == "synthetic-proof" && echoed["environment_clean"] == true && echoed["binary_write_blocked"] == true,
        "SPKI mode changed routing, proof or process isolation");
    value.headers[0].second = "old-helper";
    const auto oldHelper = performQtClientApiUdpRequest(helper(), value);
    expect(oldHelper.error == QtClientApiUdpError::Unavailable && oldHelper.legacyInvalidRequest && oldHelper.body.isEmpty(),
        "SPKI unsupported helper negotiated a legacy trust mode");
    value.headers[0].second = "helper-error";
    const auto invalidTLS = performQtClientApiUdpRequest(helper(), value);
    expect(invalidTLS.error == QtClientApiUdpError::Unavailable && !invalidTLS.legacyInvalidRequest && invalidTLS.body.isEmpty(),
        "SPKI verification failure did not fail closed");
}
void spkiTrustValidationBeforeHelper()
{
    for (const auto transport : {ClientApiTransportMode::HttpsTcp, ClientApiTransportMode::Http3Udp}) {
        expect(isValidClientApiTrustConfiguration(transport, ClientApiTrustMode::SpkiSha256, {}, {}, SpkiSha256),
            "canonical SPKI configuration rejected");
        expect(!isValidClientApiTrustConfiguration(transport, ClientApiTrustMode::SpkiSha256, publicCa().toStdString(), {}, SpkiSha256) &&
            !isValidClientApiTrustConfiguration(transport, ClientApiTrustMode::SpkiSha256, {}, LeafSha256, SpkiSha256) &&
            !isValidClientApiTrustConfiguration(transport, ClientApiTrustMode::CertificateAuthority, publicCa().toStdString(), {}, SpkiSha256) &&
            !isValidClientApiTrustConfiguration(transport, ClientApiTrustMode::LeafSha256, {}, LeafSha256, SpkiSha256),
            "mixed SPKI/CA/leaf trust accepted");
    }
    const std::string canonical = SpkiSha256;
    const std::vector<std::string> invalidPins{
        {}, "SHA256/" + canonical.substr(7), canonical.substr(0, canonical.size() - 1U),
        canonical.substr(0, 8) + '\n' + canonical.substr(8), canonical.substr(0, 49) + "B=",
        "sha256/_" + canonical.substr(8), LeafSha256,
        "sha256/" + QByteArray(31, '\0').toBase64().toStdString(),
        "sha256/" + QByteArray(33, '\0').toBase64().toStdString(),
    };
    for (const auto& pin : invalidPins) {
        for (const auto transport : {ClientApiTransportMode::HttpsTcp, ClientApiTransportMode::Http3Udp})
            expect(!isValidClientApiTrustConfiguration(transport, ClientApiTrustMode::SpkiSha256, {}, {}, pin),
                "noncanonical SPKI configuration accepted");
        auto value = request();
        value.trustedCaPem.clear(); value.trustMode = ClientApiTrustMode::SpkiSha256; value.spkiSha256 = pin;
        expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable,
            "noncanonical SPKI request reached synthetic helper");
    }
    for (const auto trust : {ClientApiTrustMode::CertificateAuthority, ClientApiTrustMode::LeafSha256, ClientApiTrustMode::SpkiSha256}) {
        auto value = request();
        value.trustMode = trust; value.spkiSha256 = SpkiSha256;
        if (trust == ClientApiTrustMode::LeafSha256) { value.trustedCaPem.clear(); value.leafCertificateSha256 = LeafSha256; }
        expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable,
            "mixed SPKI request reached synthetic helper");
    }
    expect(!isValidClientApiTrustConfiguration(static_cast<ClientApiTransportMode>(99), ClientApiTrustMode::SpkiSha256, {}, {}, SpkiSha256),
        "invalid transport accepted SPKI");
    expect(isValidClientApiTrustConfiguration(ClientApiTransportMode::HttpsTcp, ClientApiTrustMode::CertificateAuthority, {}, {}),
        "legacy platform-root TCP trust changed");
}
void noticesQueryAndPatchRequestRoundtrip()
{
    for (const auto locale : {"ru", "en", "zh", "fr", "de"}) {
        auto value = request();
        value.method = "GET"; value.body.clear();
        value.url = QUrl(QString("https://1.1.1.1:8443/v1/notices?locale=") + locale);
        const auto result = performQtClientApiUdpRequest(helper(), value);
        expect(result.error == QtClientApiUdpError::None &&
            Json::parse(result.body.constData())["url"] == value.url.toEncoded(QUrl::FullyEncoded).toStdString(),
            "canonical notice query changed or failed before helper");
    }
    for (const auto path : {"/v1/notices?", "/v1/notices?locale=", "/v1/notices?locale=es", "/v1/notices?locale=RU",
        "/v1/notices?locale=ru&locale=en", "/v1/notices?locale=ru&x=1", "/v1/client-config?locale=ru", "/v1/profile?locale=ru"}) {
        auto value = request(); value.method = "GET"; value.body.clear();
        value.url = QUrl(QString("https://1.1.1.1:8443") + path);
        expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable,
            "unsupported query reached synthetic helper");
    }
    auto value = request();
    value.method = "PATCH";
    value.url = QUrl(QString("https://1.1.1.1:8443/v1/devices/") + DeviceId);
    value.body = "{\"name\":\"synthetic-device\"}";
    const auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::None, "device PATCH failed before helper");
    const auto echoed = Json::parse(result.body.constData());
    expect(echoed["method"] == "PATCH" && echoed["body_base64"] == value.body.toBase64().toStdString(),
        "device PATCH method/body changed");
}
void invalidTrustFailsBeforeHelper()
{
    struct InvalidTrust { ClientApiTrustMode mode; std::string ca; std::string pin; };
    const auto ca = publicCa().toStdString();
    const std::vector<InvalidTrust> cases{
        {ClientApiTrustMode::LeafSha256, ca, LeafSha256},
        {ClientApiTrustMode::CertificateAuthority, ca, LeafSha256},
        {ClientApiTrustMode::CertificateAuthority, {}, LeafSha256},
        {ClientApiTrustMode::CertificateAuthority, {}, {}},
        {static_cast<ClientApiTrustMode>(0), ca, {}},
        {static_cast<ClientApiTrustMode>(99), {}, LeafSha256},
        {ClientApiTrustMode::LeafSha256, {}, {}},
        {ClientApiTrustMode::LeafSha256, {}, std::string(63, 'a')},
        {ClientApiTrustMode::LeafSha256, {}, std::string(65, 'a')},
        {ClientApiTrustMode::LeafSha256, {}, std::string(64, 'A')},
        {ClientApiTrustMode::LeafSha256, {}, std::string(64, 'g')},
        {ClientApiTrustMode::LeafSha256, {}, std::string(63, 'a') + '\n'},
    };
    for (const auto& invalid : cases) {
        auto value = request();
        value.trustMode = invalid.mode; value.trustedCaPem = QByteArray::fromStdString(invalid.ca);
        value.leafCertificateSha256 = invalid.pin;
        // This fixture accepts and echoes any JSON it receives. An accidentally
        // launched request would succeed, not return the expected refusal.
        expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable,
            "invalid trust reached the helper");
        auto configuration = apiConfiguration();
        configuration.trustMode = invalid.mode; configuration.trustedCaPem = invalid.ca;
        configuration.leafCertificateSha256 = invalid.pin;
        bool rejected = false;
        try { QtNetworkClientApi api(configuration); } catch (const std::invalid_argument&) { rejected = true; }
        expect(rejected, "invalid API trust configuration accepted");
    }
    auto configuration = apiConfiguration();
    configuration.transportMode = ClientApiTransportMode::HttpsTcp;
    configuration.trustMode = ClientApiTrustMode::LeafSha256;
    configuration.trustedCaPem.clear(); configuration.leafCertificateSha256 = LeafSha256;
    bool rejected = false;
    try { QtNetworkClientApi api(configuration); } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "leaf trust reached the HTTPS TCP path");
}
void apiLeafPinPreservesValidation()
{
    auto configuration = apiConfiguration();
    configuration.trustMode = ClientApiTrustMode::LeafSha256;
    configuration.trustedCaPem.clear(); configuration.leafCertificateSha256 = LeafSha256;
    QtNetworkClientApi api(configuration);
    const auto result = api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"echo\"");
    expect(result.succeeded(), "API rejected valid leaf pin with empty CA");
    const auto echoed = Json::parse(result.value->signedManifest);
    exactRequestSchema(echoed, true);
    expect(header(echoed, "DPoP") == proof() && header(echoed, "Authorization").starts_with("DPoP "),
        "leaf mode changed authorization");
    const auto invalid = api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"duplicate-header\"");
    expect(invalid.error == ClientApiError::InvalidResponse, "leaf mode bypassed shared response validation");
    const auto failed = api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"helper-error\"");
    // The old helper has no authenticated delivery evidence. Refuse the
    // response without claiming that a mutation was never delivered or
    // permitting another transport to replay it.
    expect(failed.error == ClientApiError::TlsIntercepted && !failed.value,
        "leaf verification failure lost its explicit TLS trust refusal");
    expect(api.setTunnelRoute(true) && api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), {}).error == ClientApiError::TransportFailure,
        "leaf mode bypassed required route");
}
void isolatedEnvironment()
{
    const auto prior = qgetenv("HTTPS_PROXY");
    struct Restore { QByteArray value; ~Restore() { if (value.isNull()) qunsetenv("HTTPS_PROXY"); else qputenv("HTTPS_PROXY", value); } } restore{prior};
    qputenv("HTTPS_PROXY", "http://127.0.0.1:9");
    const auto result = performQtClientApiUdpRequest(helper(), request());
    expect(result.error == QtClientApiUdpError::None && Json::parse(result.body.constData())["environment_clean"] == true,
        "caller proxy or CA environment reached helper");
}
void exactRoute()
{
    auto value = request();
    value.route = devour::agent::LocalAgentTunnelRoute{{ProfileId, DeviceId, 7, "44444444-4444-4444-8444-444444444444"},
        12345, {"10.8.0.2"}, {"10.8.0.1"}};
    const auto result = performQtClientApiUdpRequest(helper(), value);
    expect(result.error == QtClientApiUdpError::None, "typed route rejected");
    const auto echoed = Json::parse(result.body.constData());
    expect(echoed["route"] == Json{{"interface_id", 12345}, {"source_addresses", {"10.8.0.2"}}}, "exact route changed");
}
void executablePinAndPath()
{
    auto configuration = helper();
    configuration.expectedSha256[0] = configuration.expectedSha256[0] == 'a' ? 'b' : 'a';
    expect(performQtClientApiUdpRequest(configuration, request()).error == QtClientApiUdpError::Unavailable, "wrong executable hash accepted");
    configuration = helper(); configuration.helperPath = L"devour-helper.exe";
    expect(performQtClientApiUdpRequest(configuration, request()).error == QtClientApiUdpError::Unavailable, "relative executable accepted");
    configuration.helperPath = L"\\\\server\\share\\helper.exe";
    expect(performQtClientApiUdpRequest(configuration, request()).error == QtClientApiUdpError::Unavailable, "UNC executable accepted");
    configuration.helperPath = L"W:\\helper.exe";
    expect(performQtClientApiUdpRequest(configuration, request()).error == QtClientApiUdpError::Unavailable, "forbidden drive accepted");
}
#ifdef _WIN32
void localHelperRefusalsHavePreciseBoundedReasons()
{
    auto configuration = helper();
    configuration.expectedSha256[0] = configuration.expectedSha256[0] == 'a' ? 'b' : 'a';
    auto result = performQtClientApiUdpRequest(configuration, request());
    expect(result.error == QtClientApiUdpError::Unavailable &&
        result.localFailure == QtClientApiUdpLocalFailure::HelperIntegrity,
        "executable pin refusal lost its integrity reason");
    configuration = helper(); configuration.helperPath = L"relative-helper.exe";
    result = performQtClientApiUdpRequest(configuration, request());
    expect(result.error == QtClientApiUdpError::Unavailable &&
        result.localFailure == QtClientApiUdpLocalFailure::HelperPath,
        "unsafe executable path looked like an internet failure");
    QTemporaryDir temporary;
    expect(temporary.isValid(), "helper missing-file fixture unavailable");
    configuration = helper();
    configuration.helperPath = std::filesystem::path(temporary.filePath("absent-udp-helper.exe").toStdWString()).make_preferred();
    result = performQtClientApiUdpRequest(configuration, request());
    expect(result.error == QtClientApiUdpError::Unavailable &&
        result.localFailure == QtClientApiUdpLocalFailure::HelperMissing && result.nativeError == ERROR_FILE_NOT_FOUND,
        "missing executable lost its local Win32 reason");
    expect(performQtClientApiUdpRequest(helper(), request()).error == QtClientApiUdpError::None,
        "local helper admission refusal poisoned the next valid operation");
}

#endif
void cancelledHelperIsReapedByTheImmediateNextRequest()
{
    std::stop_source stop;
    auto value = request("deadline");
    value.stopToken = stop.get_token();
    QtClientApiUdpResponse cancelled;
    std::thread worker([&] { cancelled = performQtClientApiUdpRequest(helper(), value); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    stop.request_stop();
    worker.join();
    expect(cancelled.error == QtClientApiUdpError::Cancelled, "synthetic helper did not cancel");
    const auto started = std::chrono::steady_clock::now();
    auto next = request(); next.deadline = std::chrono::seconds(2);
    const auto resumed = performQtClientApiUdpRequest(helper(), next);
    expect(resumed.error == QtClientApiUdpError::None && resumed.status == 200 &&
        std::chrono::steady_clock::now() - started < std::chrono::seconds(3),
        "immediate next request needed an external retry loop to recover the owned cancelled slot");
}
void rejectsHardlinkedBinary()
{
#ifdef _WIN32
    // NTFS hard links cannot cross volumes. Keep this disposable alias on the
    // same volume as the independently built native synthetic helper.
    QTemporaryDir temporary(QCoreApplication::applicationDirPath() + "/udp-fixture-XXXXXX");
    expect(temporary.isValid(), "temporary helper path unavailable");
    auto configuration = helper();
    const auto linked = temporary.filePath("hardlinked-helper.exe");
    expect(CreateHardLinkW(linked.toStdWString().c_str(), configuration.helperPath.c_str(), nullptr) != FALSE,
        "synthetic hardlink setup failed");
    struct Remove { QString path; ~Remove() { QFile::remove(path); } } remove{linked};
    configuration.helperPath = std::filesystem::path(linked.toStdWString());
    expect(performQtClientApiUdpRequest(configuration, request()).error == QtClientApiUdpError::Unavailable,
        "hardlinked executable accepted");
#endif
}
void boundedRequestAndTimeout()
{
    auto value = request(); value.body = QByteArray(512 * 1024 + 1, 's');
    expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable, "request bound ignored");
    value = request(); value.trustedCaPem.clear();
    expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable, "empty CA accepted");
    value = request("deadline"); value.deadline = std::chrono::milliseconds(150);
    const auto began = std::chrono::steady_clock::now();
    expect(performQtClientApiUdpRequest(helper(), value).error == QtClientApiUdpError::Unavailable &&
        std::chrono::steady_clock::now() - began < std::chrono::seconds(4), "helper deadline was not enforced");

    // Cancellation does not promise synchronous OS process/I/O teardown.
    // The single slot stays quarantined until every native operation is
    // terminal. Verify bounded recovery explicitly before parser-only cases;
    // do not mistake that fail-closed admission refusal for parser behavior.
    const auto recoveryDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            recoveryDeadline - std::chrono::steady_clock::now());
        expect(left.count() > 0, "UDP operation slot did not recover after deadline cleanup");
        auto probe = request();
        probe.deadline = (std::min)(left, std::chrono::milliseconds(250));
        const auto recovered = performQtClientApiUdpRequest(helper(), probe);
        if (recovered.error == QtClientApiUdpError::None) {
            expect(recovered.status == 200 && !recovered.body.isEmpty(),
                "post-deadline recovery returned an incomplete response");
            const auto echoed = Json::parse(recovered.body.constData());
            expect(header(echoed, "X-Request-ID") == RequestId &&
                header(echoed, "DPoP") == "synthetic-proof" &&
                header(echoed, "X-Test-Mode") == "echo",
                "post-deadline recovery changed the admitted synthetic request");
            break;
        }
        expect(recovered.error == QtClientApiUdpError::Unavailable && recovered.body.isEmpty(),
            "post-deadline quarantine produced an unexpected result");
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}
void protocolFailures()
{
    for (const auto mode : {"duplicate", "malformed", "bad-base64", "unknown-field", "string-status"}) refused(mode, QtClientApiUdpError::InvalidResponse);
    for (const auto mode : {"schema2-bad-count", "schema2-bad-write-count", "schema2-bad-received-aggregate",
             "schema2-bad-write-aggregate", "schema2-bad-stage", "schema2-overflow", "schema2-missing-diagnostics"}) {
        refused(mode, QtClientApiUdpError::InvalidResponse);
    }
    refused("helper-error", QtClientApiUdpError::Unavailable);
    refused("nonzero", QtClientApiUdpError::Unavailable);
    refused("oversized", QtClientApiUdpError::Unavailable);
}
void apiPreservesValidationAndProof()
{
    QtNetworkClientApi api(apiConfiguration());
    const auto result = api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"echo\"");
    expect(result.succeeded(), "HTTP3 profile fetch failed");
    const auto echoed = Json::parse(result.value->signedManifest);
    expect(header(echoed, "DPoP") == proof() && header(echoed, "Authorization").starts_with("DPoP ") &&
        header(echoed, "X-Request-ID") == RequestId && header(echoed, "If-None-Match") == "\"echo\"", "authentication headers changed");
    for (const auto mode : {"wrong-request", "duplicate-header", "bad-length", "redirect"}) {
        const auto bad = api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"" + std::string(mode) + "\"");
        expect(bad.error == ClientApiError::InvalidResponse, "shared HTTP response validation bypassed");
    }
    const auto problem = api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"problem\"");
    expect(problem.error == ClientApiError::Unauthorized, "shared problem validation bypassed");
}
void requiredTunnelRouteStaysSocketBound()
{
    constexpr std::uint64_t syntheticLuid = 12345;
    QtNetworkClientApi routed(apiConfiguration());
    expect(routed.setTunnelRoute(true, devour::agent::LocalAgentTunnelRoute{
        {ProfileId, DeviceId, 7, "44444444-4444-4444-8444-444444444444"}, syntheticLuid, {"10.8.0.2"}, {"10.8.0.1"}}),
        "tunnel route fixture rejected");
    const auto viaRoutes = routed.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), "\"echo\"");
    expect(viaRoutes.succeeded() && Json::parse(viaRoutes.value->signedManifest)["route"]["interface_id"] == syntheticLuid,
        "a required tunnel route was dropped for a best-route snapshot");
}

void noDirectFallback()
{
    auto config = apiConfiguration(); config.udpHelperPath.clear();
    QtNetworkClientApi unavailable(config);
    expect(unavailable.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), {}).error == ClientApiError::TransportFailure,
        "missing UDP helper did not fail closed");
    QtNetworkClientApi api(apiConfiguration());
    expect(api.setTunnelRoute(true) && api.fetchProfile({.requestId = RequestId}, DeviceId, token(), proof(), {}).error == ClientApiError::TransportFailure,
        "missing required route fell back");
    expect(!api.setOrigin("https://api.example.test") && !api.setOrigin("http://1.1.1.1"), "UDP origin validation weakened");
}
void allApiMethodsUseHelper()
{
    QtNetworkClientApi api(apiConfiguration());
    const ClientRequestContext mutation{RequestId, "55555555-5555-4555-8555-555555555555"};
    EnrollmentChallengeRequest challenge{.accessKeyId = std::string(32, 'a'), .accessKeyProof = proof(),
        .encryptionKeyId = "x25519-synthetic-test-identity", .platform = "windows", .appVersion = "0.3.0"};
    challenge.signingPublicKey[0] = 1; challenge.encryptionPublicKey[0] = 2;
    expect(api.fetchCatalog({.requestId = RequestId}).error == ClientApiError::Unauthorized &&
        api.createEnrollmentChallenge(mutation, challenge).error == ClientApiError::Unauthorized &&
        api.completeEnrollment(mutation, DeviceId, proof()).error == ClientApiError::Unauthorized &&
        api.refreshSession(mutation, DeviceId, token(), proof()).error == ClientApiError::Unauthorized &&
        api.reconcileProfile(mutation, DeviceId, ProfileId, ReconcileReason::ManualRepair, 7, token(), proof()).error == ClientApiError::Unauthorized &&
        api.revokeDevice(mutation, DeviceId, token(), proof()).error == ClientApiError::Unauthorized,
        "an API operation bypassed the HTTP3-only helper or common problem validator");
}
} // namespace

int main(int argc, char** argv)
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    QCoreApplication application(argc, argv);
    std::vector<std::pair<const char*, std::function<void()>>> tests;
#ifdef _WIN32
    tests = {{"exact method URL body headers and executable lock", exactRoundtrip}, {"private helper environment", isolatedEnvironment},
        {"leaf pin schema and private routed roundtrip", leafPinRoundtrip}, {"invalid trust refused before helper", invalidTrustFailsBeforeHelper},
        {"SPKI schema routing and no legacy downgrade", spkiPinRoundtripAndNoLegacyFallback},
        {"canonical SPKI and mixed trust refusal", spkiTrustValidationBeforeHelper},
        {"notices canonical locale and device PATCH request", noticesQueryAndPatchRequestRoundtrip},
        {"API leaf pin preserves validation and route policy", apiLeafPinPreservesValidation},
        {"schema2 UDP diagnostics roundtrip", schema2DiagnosticsRoundtrip},
        {"blocked UDP and slow service have distinct delivery evidence", deliveryEvidenceDistinguishesBlockedUdpFromSlowServer},
        {"valid helper abort retains real cause and replay-safe retry policy", validHelperAbortPreservesCauseAndSafeRetryPolicy},
        {"any unavailable UDP retains helper cause and replay safety", unavailableUdpPreservesHelperCauseAndReplaySafety},
        {"diagnostics one-attempt context preserves delivery-evidence fallback", diagnosticsOneAttemptContextPreservesDeliveryEvidenceFallback},
        {"old helper invalid-request fallback", oldHelperFallbackRoundtrip},
        {"no legacy fallback after route error", noLegacyFallbackAfterRouteError},
        {"cancel and expired absolute deadline before helper", cancellationAndAbsoluteDeadlineBeforeHelper},
        {"diagnostics POST disables UDP legacy retry", diagnosticsPostDisablesLegacyRetry},
        {"original UDP deadline survives legacy retry delay", originalDeadlineSurvivesLegacyRetryDelay},
        {"UDP cancellation during helper wait is bounded", cancellationDuringHelperWaitIsBounded},
        {"active UDP operation blocks concurrent admission", activeOperationBlocksConcurrentAdmission},
        {"cancelled helper reaped by the immediate next request", cancelledHelperIsReapedByTheImmediateNextRequest},
        {"exact privileged route tuple", exactRoute},
        {"pinned executable and safe path", executablePinAndPath}, {"hardlinked helper rejected", rejectsHardlinkedBinary},
        {"local helper admission has precise reasons", localHelperRefusalsHavePreciseBoundedReasons},
        {"request bounds and deadline cleanup", boundedRequestAndTimeout},
        {"strict helper protocol and output bounds", protocolFailures}, {"shared API validation and DPoP", apiPreservesValidationAndProof},
        {"no TCP or missing-route fallback", noDirectFallback},
        {"required tunnel route stays socket-bound", requiredTunnelRouteStaysSocketBound}, {"all API methods use one-shot helper", allApiMethodsUseHelper}};
#else
    tests = {{"unsupported host refuses UDP transport", [] {
        expect(performQtClientApiUdpRequest({}, request()).error == QtClientApiUdpError::Unavailable, "unsupported host accepted helper");
    }}};
#endif
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
        catch (...) { std::cerr << "[FAIL] " << name << ": unknown exception\n"; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
