#include "client/QtNetworkClientApi.h"
#include "client/QtTunnelBoundProxy.h"
#include "diagnostics/DiagnosticLog.h"
#include "app/ConfiguredClientLifecycleRuntime.h"
#include "client/SignedPolicy.h"
#include "profile/ManifestCache.h"
#include "profile/CatalogTrust.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>
#include "agent/WindowsClientUserContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"
#endif

#include <QByteArray>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QHostAddress>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkDatagram>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslSocket>
#include <QUdpSocket>

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#ifdef _WIN32
namespace devour::agent {
class DiagnosticActorTestFixture final {
public:
    class Lifetime final : public IDiagnosticActorLifetime {
    public:
        bool alive() const noexcept override { return true; }
    };
    static AuthenticatedDiagnosticActor forSid(const std::string_view sid, const std::uint64_t epoch)
    {
        AuthenticatedDiagnosticActor::OwnerKey process{}; process.fill(73U);
        AuthenticatedDiagnosticActor::OwnerKey logon{}; logon.fill(75U);
        return AuthenticatedDiagnosticActor(process, epoch, std::make_shared<Lifetime>(),
            windowsUserPrincipalDigest(sid), logon);
    }
};
}
#endif

namespace {

using Json = nlohmann::json;
using devour::client::ClientApiError;
using devour::client::ClientApiRequestControl;
using devour::client::ClientRequestContext;
using devour::client::ClientSignedResource;
using devour::client::EnrollmentChallengeRequest;
using devour::client::ProfileFetchStatus;
using devour::client::QtNetworkClientApi;
using devour::client::QtNetworkClientApiConfiguration;
using devour::client::ReconcileReason;

constexpr std::string_view RequestId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view IdempotencyKey =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view ChallengeId =
    "33333333-3333-4333-8333-333333333333";
constexpr std::string_view PairingId =
    "33333333-3333-4333-8333-333333333334";
constexpr std::string_view DeviceId =
    "44444444-4444-4444-8444-444444444444";
constexpr std::string_view ProfileId =
    "55555555-5555-4555-8555-555555555555";
constexpr std::string_view RefreshFamilyId =
    "66666666-6666-4666-8666-666666666666";
constexpr std::string_view OperationId =
    "77777777-7777-4777-8777-777777777777";
constexpr std::string_view EncryptionKeyId =
    "x25519-0123456789abcdef0123456789abcdef0123456789abcdef01234567";
constexpr std::string_view EnrollmentCode =
    "ABCD-EFGH-1234-5678";
constexpr std::string_view AccessToken =
    "access-token-generation-one-000000000000000";
constexpr std::string_view RefreshCredential =
    "refresh-credential-generation-one-000000000000";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] std::string proof()
{
    return std::string(24U, 'a') + "." +
        std::string(24U, 'b') + "." +
        std::string(32U, 'c');
}

[[nodiscard]] std::vector<std::uint8_t> bytes(
    const std::string_view value)
{
    return std::vector<std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(value.data()),
        reinterpret_cast<const std::uint8_t*>(
            value.data() + value.size()));
}

[[nodiscard]] std::string secretText(
    const devour::profile::SecretBytes& secret)
{
    return std::string(
        reinterpret_cast<const char*>(secret.bytes().data()),
        secret.size());
}

[[nodiscard]] std::string lower(std::string value)
{
    std::ranges::transform(
        value, value.begin(), [](const unsigned char character) {
            return static_cast<char>(std::tolower(character));
        });
    return value;
}

struct CapturedRequest {
    std::string method;
    std::string target;
    std::map<std::string, std::string, std::less<>> headers;
    QByteArray body;
};

struct ResponseSpec {
    int status{200};
    std::string reason{"OK"};
    std::vector<std::pair<std::string, std::string>> headers;
    QByteArray body;
    bool addContentLength{true};
    bool holdOpen{false};
};

class LoopbackHttpServer final {
public:
    LoopbackHttpServer()
    {
        expect(
            server_.listen(QHostAddress::LocalHost, 0),
            "loopback HTTP server could not listen");
        QObject::connect(
            &server_,
            &QTcpServer::newConnection,
            &server_,
            [this] { acceptConnections(); });
    }

    [[nodiscard]] std::string baseUrl() const
    {
        return "http://127.0.0.1:" +
            std::to_string(server_.serverPort());
    }

    void enqueue(ResponseSpec response)
    {
        responses_.push_back(std::move(response));
    }

    [[nodiscard]] const std::vector<CapturedRequest>& requests() const
        noexcept
    {
        return requests_;
    }

private:
    void acceptConnections()
    {
        while (server_.hasPendingConnections()) {
            QTcpSocket* socket = server_.nextPendingConnection();
            expect(socket != nullptr, "pending socket was null");
            buffers_.emplace(socket, QByteArray{});
            QObject::connect(
                socket,
                &QTcpSocket::readyRead,
                &server_,
                [this, socket] { receive(socket); });
            QObject::connect(
                socket,
                &QTcpSocket::disconnected,
                &server_,
                [this, socket] {
                    buffers_.erase(socket);
                    socket->deleteLater();
                });
        }
    }

    void receive(QTcpSocket* socket)
    {
        auto buffer = buffers_.find(socket);
        if (buffer == buffers_.end()) {
            return;
        }
        buffer->second.append(socket->readAll());
        const qsizetype headerEnd =
            buffer->second.indexOf("\r\n\r\n");
        if (headerEnd < 0) {
            return;
        }

        const QByteArray headerBlock =
            buffer->second.left(headerEnd);
        const QList<QByteArray> lines = headerBlock.split('\n');
        if (lines.isEmpty()) {
            return;
        }
        const QList<QByteArray> requestLine =
            lines.front().trimmed().split(' ');
        if (requestLine.size() != 3) {
            return;
        }

        CapturedRequest request;
        request.method = requestLine[0].toStdString();
        request.target = requestLine[1].toStdString();
        std::size_t contentLength = 0;
        for (qsizetype index = 1; index < lines.size(); ++index) {
            const QByteArray line = lines[index].trimmed();
            const qsizetype separator = line.indexOf(':');
            if (separator <= 0) {
                continue;
            }
            const std::string name =
                lower(line.left(separator).trimmed().toStdString());
            const std::string value =
                line.mid(separator + 1).trimmed().toStdString();
            request.headers.emplace(name, value);
            if (name == "content-length") {
                contentLength =
                    static_cast<std::size_t>(
                        std::stoull(value));
            }
        }

        const qsizetype bodyStart = headerEnd + 4;
        if (buffer->second.size() - bodyStart <
            static_cast<qsizetype>(contentLength)) {
            return;
        }
        request.body = buffer->second.mid(
            bodyStart, static_cast<qsizetype>(contentLength));
        requests_.push_back(std::move(request));
        buffers_.erase(buffer);
        respond(socket);
    }

    void respond(QTcpSocket* socket)
    {
        expect(!responses_.empty(), "unexpected HTTP request");
        ResponseSpec response = std::move(responses_.front());
        responses_.pop_front();
        if (response.holdOpen) {
            return;
        }

        QByteArray encoded;
        encoded.append("HTTP/1.1 ");
        encoded.append(QByteArray::number(response.status));
        encoded.append(' ');
        encoded.append(response.reason);
        encoded.append("\r\nConnection: close\r\n");
        for (const auto& [name, value] : response.headers) {
            encoded.append(name);
            encoded.append(": ");
            encoded.append(value);
            encoded.append("\r\n");
        }
        if (response.addContentLength) {
            encoded.append("Content-Length: ");
            encoded.append(QByteArray::number(response.body.size()));
            encoded.append("\r\n");
        }
        encoded.append("\r\n");
        encoded.append(response.body);
        socket->write(encoded);
        socket->disconnectFromHost();
    }

    QTcpServer server_;
    std::deque<ResponseSpec> responses_;
    std::map<QTcpSocket*, QByteArray> buffers_;
    std::vector<CapturedRequest> requests_;
};

[[nodiscard]] ResponseSpec jsonResponse(
    const int status,
    const std::string& reason,
    const std::string& body,
    const std::string& contentType = "application/json")
{
    return {
        .status = status,
        .reason = reason,
        .headers = {{"Content-Type", contentType}},
        .body = QByteArray::fromStdString(body),
    };
}

[[nodiscard]] std::string challengeJson()
{
    return
        "{\"challenge_id\":\"" + std::string(ChallengeId) +
        "\",\"nonce\":\"server_nonce_1234567890\","
        "\"expires_at\":\"2026-07-27T13:00:00Z\","
        "\"server_time\":\"2026-07-27T12:00:00Z\"}";
}

[[nodiscard]] std::string sessionJson()
{
    return
        "{\"token_type\":\"DPoP\",\"access_token\":\"" +
        std::string(AccessToken) +
        "\",\"access_expires_at\":\"2026-07-27T12:15:00Z\","
        "\"refresh_credential\":\"" +
        std::string(RefreshCredential) +
        "\",\"refresh_family_id\":\"" +
        std::string(RefreshFamilyId) + "\"}";
}

[[nodiscard]] std::string completionJson()
{
    Json response = Json::parse(sessionJson());
    response["device_id"] = DeviceId;
    response["profile_id"] = ProfileId;
    response["encryption_key_id"] = EncryptionKeyId;
    response["signed_manifest"] = {
        {"schema", 1},
        {"marker", "transport-only"},
    };
    return response.dump();
}

[[nodiscard]] std::string pairingReceiptJson(const std::string_view state = "claimed")
{
    return Json{
        {"kind", "devour-pairing"},
        {"schema", 1},
        {"audience", PairingId},
        {"version", 1},
        {"source_revision", 0},
        {"source_publication_version", 0},
        {"issued_at", "2026-07-27T12:00:00Z"},
        {"expires_at", "2026-07-27T12:05:00Z"},
        {"pairing", {
            {"pairing_id", PairingId},
            {"challenge_id", ChallengeId},
            {"state", state},
            {"nonce", std::string(43U, 'n')},
            {"fingerprint", std::string(43U, 'f')},
            {"expires_at", "2026-07-27T12:10:00Z"},
            {"as_of", "2026-07-27T12:00:00Z"},
        }},
        {"signature", {
            {"alg", "ed25519"},
            {"canonicalization", "devour-json-v1"},
            {"key_id", "pairing-test"},
            {"value", std::string(86U, 'A') + "=="},
        }},
    }.dump();
}

[[nodiscard]] std::string pairingCompletionReceiptJson()
{
    return Json{
        {"kind", "devour-pairing-completion"},
        {"schema", 1},
        {"audience", PairingId},
        {"version", 2},
        {"source_revision", 0},
        {"source_publication_version", 0},
        {"issued_at", "2026-07-27T12:00:00Z"},
        {"expires_at", "2026-07-27T12:01:00Z"},
        {"completion", {
            {"pairing_id", PairingId},
            {"challenge_id", ChallengeId},
            {"operation_id", OperationId},
            {"device_id", DeviceId},
            {"profile_id", ProfileId},
            {"request_sha256", std::string(64U, 'a')},
            {"fingerprint", std::string(43U, 'f')},
            {"grant_sha256", std::string(64U, 'b')},
            {"manifest_sha256", std::string(64U, 'c')},
            {"as_of", "2026-07-27T12:00:00Z"},
        }},
        {"signature", {
            {"alg", "ed25519"},
            {"canonicalization", "devour-json-v1"},
            {"key_id", "pairing-test"},
            {"value", std::string(86U, 'A') + "=="},
        }},
    }.dump();
}

[[nodiscard]] std::string pairingCompletionJson()
{
    auto response = Json::parse(completionJson());
    response["pairing_receipt"] = Json::parse(pairingCompletionReceiptJson());
    return response.dump();
}

[[nodiscard]] std::string catalogJson()
{
    return Json{
        {"schema", 1},
        {"issued_at", "2026-07-28T10:11:12Z"},
        {"expires_at", "2026-07-28T10:16:12Z"},
        {"minimum_client_version", "0.2.0"},
        {"protocols", Json::array({"wireguard"})},
        {"signature",
         {
             {"alg", "ed25519"},
             {"canonicalization", "devour-json-v1"},
             {"key_id", "catalog-test"},
             {"value", std::string(86U, 'A') + "=="},
         }},
    }.dump();
}

[[nodiscard]] std::string problemJson(
    const int status,
    const std::string_view code,
    const std::string_view requestId = RequestId)
{
    return Json{
        {"type", "https://api.devour.invalid/problems/" +
                std::string(code)},
        {"title", "Redacted failure"},
        {"status", status},
        {"code", code},
        {"request_id", requestId},
    }.dump();
}

[[nodiscard]] QtNetworkClientApi makeClient(
    const LoopbackHttpServer& server,
    const std::chrono::milliseconds deadline =
        std::chrono::seconds(2),
    const std::size_t maximumResponseBytes = 64U * 1024U)
{
    return QtNetworkClientApi({
        .baseUrl = server.baseUrl(),
        .appVersion = "0.7.2",
        .profileBootId = std::string(64U, 'a'),
        .profileBootElapsedMilliseconds = 100000U,
        .requestDeadline = deadline,
        .maximumResponseBytes = maximumResponseBytes,
        .maximumErrorResponseBytes =
            (std::min)(maximumResponseBytes, std::size_t{4096U}),
        .allowInsecureLoopbackForTests = true,
    });
}

[[nodiscard]] ClientRequestContext mutationContext()
{
    return {
        .requestId = std::string(RequestId),
        .idempotencyKey = std::string(IdempotencyKey),
    };
}

[[nodiscard]] EnrollmentChallengeRequest challengeRequest(
    const std::vector<std::uint8_t>& enrollmentCode)
{
    EnrollmentChallengeRequest request{
        .enrollmentCode = enrollmentCode,
        .encryptionKeyId = std::string(EncryptionKeyId),
        .platform = "windows",
        .appVersion = "0.1.0",
    };
    request.signingPublicKey.fill(0x11U);
    request.encryptionPublicKey.fill(0x22U);
    return request;
}

void localNetworksUseDeviceProofAndExactActionPaths()
{
    using devour::client::LocalNetworkAction;
    using devour::client::LocalNetworkCommand;
    LoopbackHttpServer server; auto client=makeClient(server);
    const auto access=bytes(AccessToken); const auto dpop=proof();
    const auto empty=std::string("{\"schema\":1,\"networks\":[]}");
    server.enqueue(jsonResponse(200,"OK",empty));
    const auto legacy=client.localNetworks({.requestId=std::string(RequestId)},DeviceId,access,dpop,{});
    expect(legacy.succeeded() && !legacy.value->activationSupported && !legacy.value->renameSupported,
        "old schema1 wire roster never confirms activation or rename");
    const auto& get=server.requests().back();
    expect(get.method=="GET" && get.target=="/v1/local-networks" && get.headers.at("dpop")==dpop &&
        get.headers.at("authorization")=="DPoP "+std::string(AccessToken) && !get.headers.contains("idempotency-key"),"GET device auth binding");
    for (const auto action:{LocalNetworkAction::SetActive,LocalNetworkAction::Rename}) {
        server.enqueue(jsonResponse(404,"Not found","{}"));
        LocalNetworkCommand command{.action=action,.networkId=std::string(ProfileId),.name="Not saved",.active=false};
        const auto refused=client.localNetworks(mutationContext(),DeviceId,access,dpop,command);
        expect(!refused.value && refused.error==ClientApiError::CapabilityUnavailable,
            "new POST404 is an unsupported operation, never a replacement roster or local mutation");
        expect(server.requests().back().method=="POST" &&
            server.requests().back().target==*devour::client::localNetworkRequestPath(command),
            "unsupported operation retains the exact action wire path");
    }
    server.enqueue(jsonResponse(200,"OK","{\"schema\":1,\"networks\":[],\"supported_actions\":[\"rename\"]}"));
    const auto negotiated=client.localNetworks({.requestId=std::string(RequestId)},DeviceId,access,dpop,{});
    expect(negotiated.succeeded() && negotiated.value->renameSupported && !negotiated.value->activationSupported &&
        !negotiated.value->limitsKnown,"wire negotiation is per-operation and independent of limits");
    const std::string invite="RBLN1.11111111-1111-4111-8111-111111111111.entry-a.55555555-5555-4555-8555-555555555555.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    for (const auto action:{LocalNetworkAction::Create,LocalNetworkAction::Join,LocalNetworkAction::Leave,
        LocalNetworkAction::Kick,LocalNetworkAction::RotateInvite,LocalNetworkAction::Close,
        LocalNetworkAction::SetActive,LocalNetworkAction::Rename}) {
        server.enqueue(jsonResponse(200,"OK",empty));
        LocalNetworkCommand command{.action=action,.audience=std::string(DeviceId),.networkId=std::string(ProfileId),
            .entryCode="entry-a",.name="Family",.invite=invite,.targetDeviceId=std::string(DeviceId),.active=false};
        expect(client.localNetworks(mutationContext(),DeviceId,access,dpop,command).succeeded(),"network action response");
        const auto& request=server.requests().back();
        expect(request.method=="POST" && request.target==*devour::client::localNetworkRequestPath(command) &&
            request.headers.at("idempotency-key")==IdempotencyKey && request.headers.at("dpop")==dpop,"exact mutation auth/path/key");
        const auto body=Json::parse(request.body.toStdString());
        if (action==LocalNetworkAction::Create) expect(body==Json{{"entry_code","entry-a"},{"name","Family"}},"create body");
        else if (action==LocalNetworkAction::Join) expect(body==Json{{"invite",invite}},"invite in body only");
        else if (action==LocalNetworkAction::Kick) expect(body==Json{{"device_id",DeviceId}},"kick body");
        else if (action==LocalNetworkAction::SetActive) expect(body==Json{{"active",false}},"activation body");
        else if (action==LocalNetworkAction::Rename) expect(body==Json{{"name","Family"}},"rename body");
        else expect(body==Json::object(),"empty action body");
    }
    const auto count=server.requests().size();
    expect(client.localNetworks(mutationContext(),DeviceId,access,dpop,{.action=LocalNetworkAction::Join,.invite="invalid"}).error==ClientApiError::InvalidRequest &&
        server.requests().size()==count,"invalid invite never sent");
    for (const auto& [status,code,error]:std::vector<std::tuple<int,std::string,ClientApiError>>{
        {403,"local_network_premium_required",ClientApiError::LocalNetworkPremiumRequired},
        {400,"invalid_local_network_invite",ClientApiError::LocalNetworkInviteInvalid},
        {409,"local_network_owner_must_close",ClientApiError::LocalNetworkOwnerMustClose},
        {409,"local_network_owned_room_limit",ClientApiError::LocalNetworkOwnedRoomLimit},
        {409,"local_network_saved_membership_limit",ClientApiError::LocalNetworkSavedMembershipLimit},
        {409,"local_network_route_limit",ClientApiError::LocalNetworkRouteLimit}}) {
        server.enqueue(jsonResponse(status,"Refused",problemJson(status,code),"application/problem+json"));
        expect(client.localNetworks(mutationContext(),DeviceId,access,dpop,{.action=LocalNetworkAction::Close,.networkId=std::string(ProfileId)}).error==error,"typed local network refusal");
    }
    for (const auto code:{"local_network_owned_room_limit","local_network_saved_membership_limit","local_network_route_limit"}) {
        server.enqueue(jsonResponse(400,"Bad request",problemJson(400,code),"application/problem+json"));
        expect(client.localNetworks(mutationContext(),DeviceId,access,dpop,
            {.action=LocalNetworkAction::Close,.networkId=std::string(ProfileId)}).error==ClientApiError::InvalidResponse,
            "quota/route problem with the wrong HTTP status acquired typed authority");
    }
    server.enqueue(jsonResponse(404,"Not found","{}"));
    auto unsupported=client.localNetworks({.requestId=std::string(RequestId)},DeviceId,access,dpop,{});
    expect(unsupported.succeeded() && !unsupported.value->available,"older operator no capability");
    server.enqueue(jsonResponse(200,"OK","{\"schema\":1,\"networks\":\"bad\"}"));
    expect(client.localNetworks({.requestId=std::string(RequestId)},DeviceId,access,dpop,{}).error==ClientApiError::InvalidResponse,"invalid roster denied");
    auto profile=jsonResponse(200,"OK","{}","application/vnd.devour.profile+json");
    profile.headers.emplace_back("ETag","\"local-network-profile\""); server.enqueue(std::move(profile));
    expect(client.fetchProfile({.requestId=std::string(RequestId)},DeviceId,access,dpop,{}).succeeded(),"profile capability request");
#ifdef _WIN32
    expect(server.requests().back().headers.at("x-rb-local-network-capabilities")=="local-network-v1","Windows explicit local-network route capability");
#endif
}

void allOperationsUseTheWireContract()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto context = mutationContext();
    const auto enrollmentCode = bytes(EnrollmentCode);
    const auto refresh = bytes(RefreshCredential);
    const auto access = bytes(AccessToken);
    const std::string dpop = proof();

    server.enqueue(jsonResponse(200, "OK", catalogJson()));
    const auto catalog = client.fetchCatalog(
        {.requestId = std::string(RequestId)});
    expect(
        catalog.succeeded() &&
            catalog.value->signedCatalog == catalogJson(),
        "catalog response mapping drifted");
    {
        const auto& request = server.requests().back();
        expect(
            request.method == "GET" &&
                request.target == "/v1/catalog" &&
                request.headers.at("accept") == "application/json" &&
                !request.headers.contains("authorization") &&
                !request.headers.contains("dpop") &&
                !request.headers.contains("idempotency-key") &&
                request.body.isEmpty(),
            "public catalog request crossed authentication boundaries");
    }

    server.enqueue(
        jsonResponse(200, "OK", challengeJson()));
    const auto challenge =
        client.createEnrollmentChallenge(
            context, challengeRequest(enrollmentCode));
    expect(challenge.succeeded(), "challenge HTTP call failed");
    expect(
        challenge.value->challengeId == ChallengeId &&
            challenge.value->nonce == "server_nonce_1234567890",
        "challenge response mapping drifted");
    {
        const auto& request = server.requests().back();
        expect(
            request.method == "POST" &&
                request.target == "/v1/enrollment/challenge",
            "challenge method or target drifted");
        expect(
            request.headers.at("x-request-id") == RequestId &&
                request.headers.at("idempotency-key") ==
                    IdempotencyKey &&
                !request.headers.contains("authorization") &&
                !request.headers.contains("cookie"),
            "challenge headers crossed trust boundaries");
#ifdef _WIN32
        expect(request.headers.contains("x-rb-lan-capabilities") &&
                request.headers.at("x-rb-lan-capabilities") == "lan-profile-v1",
            "enrollment challenge omitted the current binary LAN capability");
#else
        expect(!request.headers.contains("x-rb-lan-capabilities"),
            "unimplemented platform advertised LAN capability");
#endif
        const Json body = Json::parse(request.body.toStdString());
        expect(
            body.at("enrollment_code").get<std::string>() ==
                    EnrollmentCode &&
                body.at("device_signing_jwk").at("kty") == "OKP" &&
                body.at("device_signing_jwk").at("crv") ==
                    "Ed25519" &&
                body.at("device_signing_jwk").at("x")
                        .get<std::string>()
                        .size() == 43U &&
                body.at("device_encryption_public_key")
                        .get<std::string>()
                        .size() == 43U,
            "challenge JSON mapping drifted");
    }

    server.enqueue(
        jsonResponse(200, "OK", completionJson()));
    const auto completion = client.completeEnrollment(
        context, ChallengeId, dpop);
    expect(completion.succeeded(), "completion HTTP call failed");
    expect(
        completion.value->deviceId == DeviceId &&
            completion.value->profileId == ProfileId &&
            secretText(completion.value->session.accessToken) ==
                AccessToken &&
            secretText(
                completion.value->session.refreshCredential) ==
                RefreshCredential,
        "completion response mapping drifted");
    {
        const auto& request = server.requests().back();
        expect(
            request.headers.at("dpop") == dpop &&
                request.headers.at("x-devour-profile-boot-id") == std::string(64U, 'a') &&
                !request.headers.contains("authorization"),
            "completion proof headers drifted");
#ifdef _WIN32
        expect(request.headers.contains("x-rb-lan-capabilities") &&
                request.headers.at("x-rb-lan-capabilities") == "lan-profile-v1",
            "enrollment completion omitted the current binary LAN capability");
#endif
        expect(
            Json::parse(request.body.toStdString())
                    .at("challenge_id")
                    .get<std::string>() == ChallengeId,
            "completion body drifted");
    }

    server.enqueue(
        jsonResponse(200, "OK", sessionJson()));
    const auto session = client.refreshSession(
        context, DeviceId, refresh, dpop);
    expect(
        session.succeeded() &&
            secretText(session.value->refreshCredential) ==
                RefreshCredential,
        "refresh response mapping failed");
    {
        const auto& request = server.requests().back();
        expect(
            request.target == "/v1/session/refresh" &&
                request.headers.at("dpop") == dpop &&
                !request.headers.contains("authorization"),
            "refresh headers drifted");
        expect(
            Json::parse(request.body.toStdString())
                    .at("refresh_credential")
                    .get<std::string>() ==
                RefreshCredential,
            "refresh credential body drifted");
    }

    ResponseSpec profile = jsonResponse(
        200,
        "OK",
        "{\"schema\":1,\"marker\":\"profile\"}",
        "application/vnd.devour.profile+json");
    profile.headers.emplace_back("ETag", "\"profile-v1\"");
    server.enqueue(std::move(profile));
    const auto fetched = client.fetchProfile(
        {.requestId = std::string(RequestId)},
        DeviceId,
        access,
        dpop,
        "\"profile-old\"");
    expect(
        fetched.succeeded() &&
            fetched.value->status == ProfileFetchStatus::Modified &&
            fetched.value->etag == "\"profile-v1\"" &&
            !fetched.value->signedManifest.empty(),
        "profile 200 mapping failed");
    {
        const auto& request = server.requests().back();
        expect(
            request.method == "GET" &&
                request.target == "/v1/profile" &&
                request.headers.at("authorization") ==
                    "DPoP " + std::string(AccessToken) &&
                request.headers.at("dpop") == dpop &&
                request.headers.at("if-none-match") ==
                    "\"profile-old\"" &&
                request.headers.at("x-devour-client-version") == "0.7.2",
            "profile request headers drifted");
#ifdef _WIN32
        expect(request.headers.contains("x-rb-lan-capabilities") &&
                request.headers.at("x-rb-lan-capabilities") == "lan-profile-v1",
            "profile request omitted the current binary LAN capability");
#else
        expect(!request.headers.contains("x-rb-lan-capabilities"),
            "unimplemented platform advertised LAN profile capability");
#endif
        expect(request.headers.at("x-devour-profile-boot-id") == std::string(64U, 'a') &&
            request.headers.at("x-devour-profile-boot-elapsed-ms") == "100000",
            "profile GET omitted current agent boot nonce");
    }

    ResponseSpec notModified{
        .status = 304,
        .reason = "Not Modified",
        .headers = {{"ETag", "\"profile-v1\""}},
    };
    server.enqueue(std::move(notModified));
    const auto cached = client.fetchProfile(
        {.requestId = std::string(RequestId)},
        DeviceId,
        access,
        dpop,
        "\"profile-v1\"");
    expect(
        cached.succeeded() &&
            cached.value->status ==
                ProfileFetchStatus::NotModified &&
            cached.value->signedManifest.empty(),
        "profile 304 mapping failed");

    server.enqueue(jsonResponse(
        202,
        "Accepted",
        "{\"operation_id\":\"" + std::string(OperationId) +
            "\",\"state\":\"accepted\"}"));
    const auto reconciled = client.reconcileProfile(
        context,
        DeviceId,
        ProfileId,
        ReconcileReason::MissingCandidate,
        42U,
        access,
        dpop);
    expect(
        reconciled.succeeded() &&
            reconciled.value->operationId == OperationId,
        "reconcile response mapping failed");
    {
        const Json body =
            Json::parse(server.requests().back().body.toStdString());
        expect(
            body.at("reason") == "missing_candidate" &&
                body.at("last_accepted_version") == 42U,
            "typed reconcile request mapping drifted");
    }

    server.enqueue(jsonResponse(
        200,
        "OK",
        "{\"operation_id\":\"" + std::string(OperationId) +
            "\",\"state\":\"completed\"}"));
    const auto revoked = client.revokeDevice(
        context, DeviceId, access, dpop);
    expect(
        revoked.succeeded() &&
            revoked.value->operationId == OperationId,
        "revoke completion mapping failed");
    {
        const auto& request = server.requests().back();
        expect(
            request.method == "DELETE" &&
                request.target ==
                    "/v1/devices/" + std::string(DeviceId) &&
                request.headers.at("authorization") ==
                    "DPoP " + std::string(AccessToken) &&
                request.headers.at("idempotency-key") ==
                    IdempotencyKey &&
                request.body.isEmpty(),
            "revoke request mapping drifted");
    }

    const std::string renamedInventory = Json{{"kind", "devour-devices"},
        {"schema", 1}, {"marker", "transport-only"}}.dump();
    server.enqueue(jsonResponse(200, "OK", renamedInventory));
    const auto renamed = client.renameAccountDevice(
        context, DeviceId, access, dpop, "{\"name\":\"Office\"}");
    expect(renamed.succeeded() && renamed.value->available &&
        renamed.value->document == renamedInventory,
        "account rename signed inventory mapping failed");
    {
        const auto& request = server.requests().back();
        expect(request.method == "PATCH" &&
            request.target == "/v1/devices/" + std::string(DeviceId) &&
            request.headers.at("authorization") == "DPoP " + std::string(AccessToken) &&
            request.headers.at("dpop") == dpop &&
            request.headers.at("idempotency-key") == IdempotencyKey &&
            request.body == QByteArray("{\"name\":\"Office\"}"),
            "account rename wire shape changed");
    }

    const std::string revokeReceipt = Json{{"kind", "devour-device-operation"},
        {"schema", 1}, {"marker", "transport-only"}}.dump();
    server.enqueue(jsonResponse(202, "Accepted", revokeReceipt));
    const auto remoteRevoke = client.revokeAccountDevice(
        context, DeviceId, access, dpop);
    expect(remoteRevoke.succeeded() && remoteRevoke.value->document == revokeReceipt,
        "account remote revoke signed operation mapping failed");
    {
        const auto& request = server.requests().back();
        expect(request.method == "POST" &&
            request.target == "/v1/devices/" + std::string(DeviceId) + "/revoke" &&
            request.headers.at("authorization") == "DPoP " + std::string(AccessToken) &&
            request.headers.at("idempotency-key") == IdempotencyKey &&
            request.body == QByteArray("{}"),
            "account remote revoke wire shape changed");
    }

    const auto pairingCode =
        bytes("ABCDEF0123456789ABCDEF0123456789ABCDEF01");
    devour::client::PairingClaimRequest claimRequest{};
    claimRequest.code = pairingCode;
    claimRequest.signingPublicKey.fill(0x33U);
    claimRequest.encryptionPublicKey.fill(0x44U);
    claimRequest.encryptionKeyId = std::string(EncryptionKeyId);
    claimRequest.platform = "windows";
    claimRequest.appVersion = "0.3.47";
    server.enqueue(jsonResponse(200, "OK", pairingReceiptJson()));
    const auto claim = client.claimPairing(context, claimRequest, dpop);
    expect(claim.succeeded() && claim.value->signedReceipt == pairingReceiptJson(),
        "pairing claim receipt mapping failed");
    {
        const auto& request = server.requests().back();
        const Json body = Json::parse(request.body.toStdString());
        expect(request.method == "POST" && request.target == "/v1/pairing/claim" &&
            request.headers.at("dpop") == dpop &&
            !request.headers.contains("authorization") &&
            body.at("code") == "ABCDEF0123456789ABCDEF0123456789ABCDEF01" &&
            body.at("device_signing_jwk").at("x").get<std::string>().size() == 43U &&
            body.at("device_encryption_public_key").get<std::string>().size() == 43U,
            "pairing claim wire shape changed");
#ifdef _WIN32
        expect(request.headers.contains("x-rb-lan-capabilities") &&
                request.headers.at("x-rb-lan-capabilities") == "lan-profile-v1",
            "pairing claim omitted the current binary LAN capability");
#endif
    }

    ResponseSpec poll = jsonResponse(200, "OK", pairingReceiptJson("approved"));
    poll.headers.emplace_back("ETag", "\"pairing-v1\"");
    server.enqueue(std::move(poll));
    const auto status = client.fetchPairingStatus(
        {.requestId = std::string(RequestId)}, PairingId, dpop, {});
    expect(status.succeeded() && status.value->etag == "\"pairing-v1\"" &&
        status.value->signedReceipt == pairingReceiptJson("approved"),
        "pairing status mapping failed");
    expect(server.requests().back().method == "GET" &&
        server.requests().back().target == "/v1/pairing/" + std::string(PairingId) &&
        !server.requests().back().headers.contains("authorization"),
        "pairing status authenticated as enrolled device");

    server.enqueue(jsonResponse(200, "OK", pairingCompletionJson()));
    const auto paired = client.completePairing(context, PairingId, dpop);
    expect(paired.succeeded() &&
        paired.value->enrollment.deviceId == DeviceId &&
        paired.value->pairingReceipt == pairingCompletionReceiptJson(),
        "pairing completion mapping failed");
    expect(server.requests().back().method == "POST" &&
        server.requests().back().target == "/v1/pairing/" + std::string(PairingId) + "/complete" &&
        server.requests().back().body == QByteArray("{}") &&
        !server.requests().back().headers.contains("authorization") &&
        server.requests().back().headers.contains("x-devour-profile-boot-id"),
        "pairing completion wire shape changed");
}

void androidEnrollmentAndPairingUseExactPlatformOnWire()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto context = mutationContext();
    const auto enrollmentCode = bytes(EnrollmentCode);
    auto enrollment = challengeRequest(enrollmentCode);
    enrollment.platform = "android";
    enrollment.appVersion = "0.5.26";
    server.enqueue(jsonResponse(200, "OK", challengeJson()));
    expect(client.createEnrollmentChallenge(context, enrollment).succeeded(),
        "Android enrollment failed before reaching the API transport");
    const auto enrollmentBody = Json::parse(server.requests().back().body.toStdString());
    expect(enrollmentBody.at("platform") == "android" && enrollmentBody.at("app_version") == "0.5.26",
        "Android enrollment lost its platform or description capability at the HTTP boundary");

    const auto pairingCode = bytes("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCD");
    devour::client::PairingClaimRequest pairing{};
    pairing.code = pairingCode;
    pairing.signingPublicKey.fill(0x33U);
    pairing.encryptionPublicKey.fill(0x44U);
    pairing.encryptionKeyId = std::string(EncryptionKeyId);
    pairing.platform = "android";
    pairing.appVersion = "0.5.26";
    server.enqueue(jsonResponse(200, "OK", pairingReceiptJson()));
    expect(client.claimPairing(context, pairing, proof()).succeeded(),
        "Android pairing failed before reaching the API transport");
    const auto pairingBody = Json::parse(server.requests().back().body.toStdString());
    expect(pairingBody.at("platform") == "android" && pairingBody.at("app_version") == "0.5.26",
        "Android pairing lost its platform or description capability at the HTTP boundary");

    const auto requests = server.requests().size();
    for (const std::string_view unsupported : {"Android", "android ", "ios", "unknown"}) {
        enrollment.platform = unsupported;
        pairing.platform = unsupported;
        expect(client.createEnrollmentChallenge(context, enrollment).error == ClientApiError::InvalidRequest &&
                client.claimPairing(context, pairing, proof()).error == ClientApiError::InvalidRequest,
            "unsupported platform bypassed the HTTP request boundary");
    }
    expect(server.requests().size() == requests,
        "invalid platform sent enrollment or pairing material to transport");
}

void additiveResponseFieldsKeepKnownContractsAndTypedRefusals()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto context = mutationContext();
    const auto extended = [](const std::string& wire) {
        auto document = Json::parse(wire); document["future_metadata"] = {{"optional", true}};
        return document.dump();
    };
    const auto enrollmentCode = bytes(EnrollmentCode);
    server.enqueue(jsonResponse(200, "OK", extended(challengeJson())));
    expect(client.createEnrollmentChallenge(context, challengeRequest(enrollmentCode)).succeeded(),
        "additive challenge metadata prevented activation");
    server.enqueue(jsonResponse(200, "OK", extended(completionJson())));
    expect(client.completeEnrollment(context, ChallengeId, proof()).succeeded(),
        "additive completion metadata prevented activation");
    const auto refresh = bytes(RefreshCredential);
    server.enqueue(jsonResponse(200, "OK", extended(sessionJson())));
    expect(client.refreshSession(context, DeviceId, refresh, proof()).succeeded(),
        "additive session metadata prevented refresh");
    server.enqueue(jsonResponse(200, "OK", extended(pairingCompletionJson())));
    expect(client.completePairing(context, PairingId, proof()).succeeded(),
        "additive pairing metadata prevented completion");
    struct ErrorCase { int status; const char* code; ClientApiError expected; };
    for (const auto item : {
             ErrorCase{409, "device_limit_reached", ClientApiError::DeviceLimitReached},
             ErrorCase{426, "client_upgrade_required", ClientApiError::UpgradeRequired},
             ErrorCase{401, "clock_skew", ClientApiError::ClockSkew},
             ErrorCase{400, "client_clock_skew", ClientApiError::ClockSkew},
             ErrorCase{503, "recovery_required", ClientApiError::ProvisioningFailed},
             ErrorCase{503, "provisioning_recovery_required", ClientApiError::ProvisioningFailed},
             ErrorCase{503, "provisioning_pending", ClientApiError::ProvisioningFailed},
             ErrorCase{503, "provisioning_unavailable", ClientApiError::ProvisioningFailed}}) {
        server.enqueue(jsonResponse(item.status, "Problem", extended(problemJson(item.status, item.code)),
            "application/problem+json"));
        expect(client.completeEnrollment(context, ChallengeId, proof()).error == item.expected,
            "authenticated typed problem lost its actual reason: " + std::string(item.code));
    }
    static_assert(static_cast<int>(ClientApiError::ProvisioningFailed) == 14);
    static_assert(static_cast<int>(ClientApiError::DeviceLimitReached) == 15);
    auto missing = Json::parse(challengeJson()); missing.erase("nonce"); missing["extra"] = true;
    server.enqueue(jsonResponse(200, "OK", missing.dump()));
    expect(client.createEnrollmentChallenge(context, challengeRequest(enrollmentCode)).error == ClientApiError::InvalidResponse,
        "unknown metadata replaced a required challenge field");
    auto wrong = Json::parse(challengeJson()); wrong["nonce"] = 42U; wrong["extra"] = true;
    server.enqueue(jsonResponse(200, "OK", wrong.dump()));
    expect(client.createEnrollmentChallenge(context, challengeRequest(enrollmentCode)).error == ClientApiError::InvalidResponse,
        "additive parser relaxed known field types");
}

void independentHealthProbeSharesTheOriginalBudget()
{
    static_assert(devour::client::ClientApiOriginProbeBudget == std::chrono::seconds(5));
    static_assert(devour::client::ClientApiOriginProbeUdpShare == std::chrono::milliseconds(3750));
    LoopbackHttpServer server;
    auto client = makeClient(server, std::chrono::milliseconds(100));
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    server.enqueue(jsonResponse(200, "OK", "{}"));
    expect(client.probeOrigin(context).succeeded(), "independent health probe failed");
    const auto& probe = server.requests().back();
    expect(probe.target == "/healthz" && probe.method == "GET" && probe.body.isEmpty() &&
        !probe.headers.contains("authorization") && !probe.headers.contains("dpop") &&
        !probe.headers.contains("idempotency-key"), "health probe leaked activation/device credentials");
    server.enqueue(jsonResponse(503, "Unavailable", problemJson(503, "catalog_unavailable"), "application/problem+json"));
    expect(client.fetchCatalog(context).error == ClientApiError::ServerUnavailable, "catalog fixture did not fail");
    server.enqueue(jsonResponse(200, "OK", challengeJson()));
    const auto code = bytes(EnrollmentCode);
    expect(client.createEnrollmentChallenge(mutationContext(), challengeRequest(code)).succeeded(),
        "optional catalog result poisoned a healthy door's enrollment");
    for (const int status : {404, 405}) {
        server.enqueue(jsonResponse(status, "Health route absent", "not published", "text/plain"));
        expect(client.probeOrigin(context).succeeded(), "optional health route became an enrollment gate");
        server.enqueue(jsonResponse(200, "OK", challengeJson()));
        expect(client.createEnrollmentChallenge(mutationContext(), challengeRequest(code)).succeeded(),
            "healthy operator without health route could not receive enrollment");
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(75);
    client.setOperationControl({.deadline = deadline});
    server.enqueue({.holdOpen = true});
    expect(client.probeOrigin(context).error == ClientApiError::RequestTimeout &&
        std::chrono::steady_clock::now() < deadline + std::chrono::milliseconds(400),
        "health probe replaced the operation deadline with its own three seconds");
    // Qt's millisecond timer may return a fraction before the absolute expiry.
    // The following assertion concerns an expired operation, not that fraction.
    std::this_thread::sleep_until(deadline);
    const auto sent = server.requests().size();
    expect(client.createEnrollmentChallenge(mutationContext(), challengeRequest(code)).error == ClientApiError::RequestTimeout &&
        server.requests().size() == sent, "activation stage restarted the expired original operation budget");
}

void problemResponsesMapOnlyAfterStrictValidation()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto context = mutationContext();
    const std::string dpop = proof();

    server.enqueue(jsonResponse(503, "Unavailable", problemJson(503, "recovery_required"),
        "application/problem+json"));
    expect(client.completeEnrollment(context, ChallengeId, dpop).error == ClientApiError::ProvisioningFailed,
        "authenticated provider failure was confused with an unreachable server");
    server.enqueue(jsonResponse(503, "Unavailable", problemJson(503, "recovery_required", ChallengeId),
        "application/problem+json"));
    expect(client.completeEnrollment(context, ChallengeId, dpop).error == ClientApiError::InvalidResponse,
        "provider failure bypassed problem request-id validation");

    server.enqueue(jsonResponse(
        401,
        "Unauthorized",
        problemJson(401, "replay_rejected"),
        "application/problem+json"));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::ReplayRejected,
        "replay problem was not mapped");

    server.enqueue(jsonResponse(
        429,
        "Too Many Requests",
        problemJson(429, "rate_limited"),
        "application/problem+json"));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::RateLimited,
        "rate-limit problem was not mapped");

    server.enqueue(jsonResponse(
        500,
        "Internal Server Error",
        problemJson(500, "internal_error"),
        "application/problem+json"));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::ServerUnavailable,
        "valid 5xx problem was not retryable");

    // Every name the service has for a record it has already discarded. An
    // unrecognised one is not a harmless gap: it falls through to
    // InvalidResponse, and the device then waits out a day-long retry window
    // for an answer the service gave in the first reply.
    for (const char* const gone : {
             "enrollment_expired",
             "challenge_expired",
             "challenge_unavailable",
         }) {
        server.enqueue(jsonResponse(
            410,
            "Gone",
            problemJson(410, gone),
            "application/problem+json"));
        expect(
            client.completeEnrollment(context, ChallengeId, dpop).error ==
                ClientApiError::EnrollmentExpired,
            std::string("discarded-challenge problem was not mapped: ") +
                gone);
    }

    server.enqueue(jsonResponse(
        410,
        "Gone",
        problemJson(410, "profile_revoked"),
        "application/problem+json"));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::Revoked,
        "revoked profile problem was not mapped");

    server.enqueue(jsonResponse(
        401,
        "Unauthorized",
        problemJson(
            401,
            "replay_rejected",
            "99999999-9999-4999-8999-999999999999"),
        "application/problem+json"));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::InvalidResponse,
        "mismatched problem request ID was trusted");

    server.enqueue(jsonResponse(
        401,
        "Unauthorized",
        "{\"status\":401,\"code\":\"unauthorized\"}",
        "application/problem+json"));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::InvalidResponse,
        "malformed problem was mapped by status alone");
}

void pendingOperationsRetryTheSameWireTupleWithFreshProof()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    unsigned generated = 0U;
    auto context = mutationContext();
    context.freshDpopProof = [&](std::string_view token) -> std::optional<std::string> {
        expect(token.empty(), "enrollment retry acquired an access token");
        return std::string(24U, static_cast<char>('d' + generated++)) + "." +
            std::string(24U, 'e') + "." + std::string(32U, 'f');
    };
    for (const auto code : {"request_in_progress", "challenge_completion_in_progress"}) {
        auto pending = Json::parse(problemJson(409, code)); pending["retry_after_sec"] = 0U;
        server.enqueue(jsonResponse(409, "Working", pending.dump(), "application/problem+json"));
    }
    server.enqueue(jsonResponse(200, "OK", completionJson()));
    expect(client.completeEnrollment(context, ChallengeId, proof()).succeeded() &&
        generated == 2U && server.requests().size() == 3U,
        "pending completion did not wait for its original operation");
    std::vector<std::string> proofs;
    for (const auto& wire : server.requests()) {
        expect(wire.target == "/v1/enrollment/complete" && wire.method == "POST" &&
            wire.headers.at("idempotency-key") == IdempotencyKey && wire.headers.at("x-request-id") == RequestId &&
            wire.body == server.requests().front().body,
            "pending completion changed request identity, body or door");
        proofs.push_back(wire.headers.at("dpop"));
    }
    expect(proofs[0] != proofs[1] && proofs[1] != proofs[2], "pending completion replayed a proof");

    context = {.requestId = std::string(RequestId), .requiredProfileVersion = 42U,
        .freshDpopProof = [&](std::string_view token) -> std::optional<std::string> {
            expect(token == AccessToken, "profile renewal retry changed original token");
            ++generated; return std::string(24U, 'p') + "." + std::string(24U, 'q') + "." + std::string(32U, 'r');
        }};
    auto pending = Json::parse(problemJson(503, "profile_renewal_pending")); pending["retry_after"] = 0U;
    server.enqueue(jsonResponse(503, "Working", pending.dump(), "application/problem+json"));
    auto profile = jsonResponse(200, "OK", "{\"schema\":1}", "application/vnd.devour.profile+json");
    profile.headers.emplace_back("ETag", "\"profile-v43\""); server.enqueue(std::move(profile));
    expect(client.fetchProfile(context, DeviceId, bytes(AccessToken), proof(), "\"profile-v42\"").succeeded() &&
        generated == 3U && server.requests().size() == 5U,
        "pending profile renewal caused an outer issuance loop");
    const auto& before = server.requests()[3]; const auto& after = server.requests()[4];
    expect(before.target == after.target && before.headers.at("if-none-match") == after.headers.at("if-none-match") &&
        before.headers.at("x-devour-profile-min-version") == "42" &&
        before.headers.at("authorization") == after.headers.at("authorization") &&
        before.headers.at("dpop") != after.headers.at("dpop"), "profile renewal retry lost its fence or fresh proof");
}

void knownServiceRefusalsStayTypedAndDoNotReplaySucceededOperations()
{
    LoopbackHttpServer server;
    auto api = makeClient(server);
    auto mutation = mutationContext();
    unsigned refreshed = 0U;
    mutation.freshDpopProof = [&](std::string_view) -> std::optional<std::string> {
        ++refreshed;
        return proof() + "r";
    };
    const ClientRequestContext read{.requestId = std::string(RequestId)};
    struct Refusal {
        int status;
        const char* code;
        ClientApiError expected;
        std::function<ClientApiError()> request;
    };
    const std::array<Refusal, 8> cases{{
        {404, "profile_not_found", ClientApiError::ProfileNotFound, [&] {
            return api.fetchProfile(read, DeviceId, bytes(AccessToken), proof(), {}).error; }},
        {409, "exit_unavailable", ClientApiError::ExitUnavailable, [&] {
            return api.selectExit(mutation, DeviceId, bytes(AccessToken), proof(), "de").error; }},
        {409, "profile_mismatch", ClientApiError::ProfileMismatch, [&] {
            return api.reconcileProfile(mutation, DeviceId, ProfileId, ReconcileReason::ManualRepair,
                7U, bytes(AccessToken), proof()).error; }},
        {400, "invalid_device_key", ClientApiError::InvalidDeviceKey, [&] {
            return api.createEnrollmentChallenge(mutation, challengeRequest(bytes(EnrollmentCode))).error; }},
        {409, "stale_operation", ClientApiError::StaleOperation, [&] {
            return api.refreshSession(mutation, DeviceId, bytes(RefreshCredential), proof()).error; }},
        {403, "subscription_inactive", ClientApiError::SubscriptionInactive, [&] {
            return api.completeEnrollment(mutation, ChallengeId, proof()).error; }},
        {409, "plan_quota_exhausted", ClientApiError::PlanQuotaExhausted, [&] {
            return api.completeEnrollment(mutation, ChallengeId, proof()).error; }},
        {503, "no_routes", ClientApiError::NoRoutes, [&] {
            return api.completeEnrollment(mutation, ChallengeId, proof()).error; }},
    }};
    for (const auto& test : cases) {
        const auto before = server.requests().size();
        server.enqueue(jsonResponse(test.status, "Service refusal", problemJson(test.status, test.code), "application/problem+json"));
        expect(test.request() == test.expected && server.requests().size() == before + 1U && refreshed == 0U &&
            devour::client::clientApiErrorCode(test.expected) == test.code,
            "known request-bound server cause became a generic response error or retried an already successful operation");
    }
    server.enqueue(jsonResponse(409, "Wrong status", problemJson(409, "profile_not_found"), "application/problem+json"));
    expect(api.fetchProfile(read, DeviceId, bytes(AccessToken), proof(), {}).error == ClientApiError::InvalidResponse,
        "known semantic cause bypassed its exact HTTP status contract");
    server.enqueue(jsonResponse(409, "Wrong request", problemJson(409, "stale_operation", ChallengeId), "application/problem+json"));
    expect(api.refreshSession(mutation, DeviceId, bytes(RefreshCredential), proof()).error == ClientApiError::InvalidResponse,
        "stale operation bypassed request binding");
}

void recoveryRetriesAreBoundedAndExposeTheServerDelay()
{
    LoopbackHttpServer server;
    auto api = makeClient(server);
    auto context = mutationContext();
    unsigned refreshed = 0U;
    std::vector<std::chrono::steady_clock::time_point> retryProofTimes;
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> {
        retryProofTimes.push_back(std::chrono::steady_clock::now());
        ++refreshed;
        return proof() + std::string(refreshed, 'r');
    };
    auto document = Json::parse(problemJson(503, "recovery_required"));
    document["retry_after"] = 60U;
    auto delayed = jsonResponse(503, "Recovery", document.dump(), "application/problem+json");
    delayed.headers.emplace_back("Retry-After", "0");
    server.enqueue(delayed);
    api.setOperationControl({.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250)});
    const auto result = api.completeEnrollment(context, ChallengeId, proof());
    expect(result.error == ClientApiError::ProvisioningFailed && result.retryAfter == std::chrono::seconds(60) &&
        server.requests().size() == 1U && refreshed == 0U,
        "server body delay was dropped or the outer owner could retry before its 60-second minimum");

    api.setOperationControl({.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8)});
    document["retry_after"] = 0U;
    auto busy = jsonResponse(503, "Recovery", document.dump(), "application/problem+json");
    for (int i = 0; i < 3; ++i) server.enqueue(busy);
    const auto started = std::chrono::steady_clock::now();
    const auto bounded = api.completeEnrollment(context, ChallengeId, proof());
    const auto observedElapsed = std::chrono::steady_clock::now() - started;
    std::cout << "[OBSERVE] recovery error=" << static_cast<int>(bounded.error)
              << " expected=" << static_cast<int>(ClientApiError::ProvisioningFailed)
              << " requests=" << server.requests().size() << " refreshed=" << refreshed
              << " elapsed_us=" << std::chrono::duration_cast<std::chrono::microseconds>(observedElapsed).count();
    for (const auto at : retryProofTimes)
        std::cout << " proof_at_us=" << std::chrono::duration_cast<std::chrono::microseconds>(at - started).count();
    std::cout << '\n';
    expect(bounded.error == ClientApiError::ProvisioningFailed && server.requests().size() == 4U && refreshed == 2U &&
        std::chrono::steady_clock::now() - started >= std::chrono::milliseconds(2900) &&
        std::chrono::steady_clock::now() - started < std::chrono::seconds(7),
        "recovery repeated more than twice or ignored its exponential minimum delay");
    expect(retryProofTimes.size() == 2U &&
        retryProofTimes[0] - started >= std::chrono::seconds(1) &&
        retryProofTimes[1] - retryProofTimes[0] >= std::chrono::seconds(2),
        "recovery generated a retry proof before its exponential minimum delay");
    const auto& first = server.requests()[1];
    for (std::size_t i = 2; i < server.requests().size(); ++i) {
        const auto& next = server.requests()[i];
        expect(next.body == first.body && next.target == first.target &&
            next.headers.at("idempotency-key") == first.headers.at("idempotency-key") &&
            next.headers.at("dpop") != first.headers.at("dpop"),
            "bounded recovery changed the original operation or reused its proof");
    }
}

void pendingRetryHonorsOriginalDeadlineCancellationAndStrictBinding()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    auto context = mutationContext();
    unsigned generated = 0U;
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> { ++generated; return proof(); };
    const auto start = std::chrono::steady_clock::now();
    client.setOperationControl({.deadline = start + std::chrono::milliseconds(250)});
    auto pending = Json::parse(problemJson(409, "challenge_completion_in_progress")); pending["retry_after_sec"] = 1U;
    server.enqueue(jsonResponse(409, "Working", pending.dump(), "application/problem+json"));
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::RequestInProgress &&
        generated == 0U && server.requests().size() == 1U &&
        std::chrono::steady_clock::now() - start < std::chrono::milliseconds(500),
        "pending retry reset deadline or ignored server delay");
    client.setOperationControl({});
    pending = Json::parse(problemJson(409, "request_in_progress", ChallengeId)); pending["retry_after_sec"] = 0U;
    server.enqueue(jsonResponse(409, "Working", pending.dump(), "application/problem+json"));
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::InvalidResponse && generated == 0U,
        "retry accepted an unbound problem");
    pending = Json::parse(problemJson(409, "request_in_progress")); pending["retry_after"] = "soon";
    server.enqueue(jsonResponse(409, "Working", pending.dump(), "application/problem+json"));
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::InvalidResponse,
        "retry accepted a malformed delay");
    std::stop_source cancelled;
    client.setOperationControl({.stopToken = cancelled.get_token()});
    pending["retry_after"] = 1U;
    server.enqueue(jsonResponse(409, "Working", pending.dump(), "application/problem+json"));
    QTimer::singleShot(40, [&] { cancelled.request_stop(); });
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::Cancelled && generated == 0U &&
        server.requests().size() == 4U, "pending delay ignored cancellation or posted another mutation");
}

void transientChallengeRetryIsBoundedAndUsesFreshOwnerProof()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    auto context = mutationContext();
    unsigned generated = 0U;
    context.freshDpopProof = [&](std::string_view token) -> std::optional<std::string> {
        expect(token.empty(), "challenge retry acquired an access token");
        return std::string(24U, static_cast<char>('k' + generated++)) + "." +
            std::string(24U, 'b') + "." + std::string(32U, 'c');
    };
    auto request = challengeRequest({});
    request.accessKeyId = std::string(32U, 'a'); request.accessKeyProof = proof();
    auto unavailable = Json::parse(problemJson(503, "service_unavailable")); unavailable["retry_after_sec"] = 0U;
    for (unsigned i = 0; i < 3U; ++i)
        server.enqueue(jsonResponse(503, "Unavailable", unavailable.dump(), "application/problem+json"));
    expect(client.createEnrollmentChallenge(context, request).error == ClientApiError::ServerUnavailable &&
        generated == 2U && server.requests().size() == 3U, "challenge transient retry was absent or unbounded");
    expect(server.requests()[0].body == server.requests()[1].body &&
        server.requests()[0].headers.at("idempotency-key") == server.requests()[2].headers.at("idempotency-key") &&
        server.requests()[0].headers.at("dpop") != server.requests()[1].headers.at("dpop"),
        "challenge retry changed owner body/idempotency or replayed its proof");
}

void exitSwitchPollsBeyondThirtyRepliesAndKeepsServerReason()
{
    using namespace std::chrono_literals;
    LoopbackHttpServer server;
    auto api = makeClient(server);
    auto context = mutationContext();
    const auto access = bytes(AccessToken);
    unsigned generated = 0;
    context.freshDpopProof = [&](std::string_view token) -> std::optional<std::string> {
        expect(token == AccessToken, "exit switch retry lost its access token domain");
        return std::string(24U, 'a') + std::to_string(++generated) + "." +
            std::string(24U, 'b') + "." + std::string(32U, 'c');
    };
    auto problem = Json::parse(problemJson(409, "request_in_progress"));
    problem["retry_after_seconds"] = 0U;
    const auto pending = [&] {
        return jsonResponse(409, "Working", problem.dump(), "application/problem+json");
    };
    for (unsigned index = 0; index < 31U; ++index) server.enqueue(pending());
    server.enqueue(jsonResponse(200, "OK", R"({
        "schema":1,"current":"de","choose_entry":true,"choose_exit":true,
        "options":[{"code":"de","region":"de","label":"Germany"}]})"));
    const auto switched = api.selectExit(context, DeviceId, access, proof(), "de");
    expect(switched.succeeded() && switched.value->current == "de" &&
        server.requests().size() == 32U && generated == 31U,
        "exit switch stopped polling before the committed selection");
    const auto& first = server.requests().front();
    for (std::size_t index = 1; index < server.requests().size(); ++index) {
        const auto& attempt = server.requests()[index];
        expect(attempt.method == "POST" && attempt.target == "/v1/exits" &&
            attempt.body == first.body && attempt.headers.at("idempotency-key") == IdempotencyKey &&
            attempt.headers.at("x-request-id") == RequestId &&
            attempt.headers.at("dpop") != server.requests()[index - 1U].headers.at("dpop"),
            "exit switch retry changed the mutation or replayed its proof");
    }

    problem["retry_after_seconds"] = 1U;
    api.setOperationControl({.deadline = std::chrono::steady_clock::now() + 250ms});
    server.enqueue(pending());
    const auto overBudget = api.selectExit(context, DeviceId, access, proof(), "de");
    expect(overBudget.error == ClientApiError::RequestInProgress &&
        overBudget.problemCode == "request_in_progress" && overBudget.retryAfter == 1s &&
        server.requests().size() == 33U, "exit switch retried before the server delay");

    problem["retry_after_seconds"] = 0U;
    api.setOperationControl({.deadline = std::chrono::steady_clock::now() + 500ms});
    server.enqueue(pending());
    server.enqueue({.holdOpen = true});
    const auto spent = api.selectExit(context, DeviceId, access, proof(), "de");
    expect(spent.error == ClientApiError::RequestInProgress &&
        spent.problemCode == "request_in_progress" && server.requests().size() == 35U,
        "exit switch lost the last confirmed server reason at the deadline");

    api.setOperationControl({});
    server.enqueue(jsonResponse(409, "Conflict", problemJson(409, "exit_unavailable"),
        "application/problem+json"));
    const auto refused = api.selectExit(context, DeviceId, access, proof(), "de");
    expect(refused.error == ClientApiError::ExitUnavailable && refused.problemCode == "exit_unavailable" &&
        server.requests().size() == 36U, "exit switch hid or retried a terminal refusal");

    problem.erase("retry_after_seconds");
    server.enqueue(pending());
    const auto unscheduled = api.selectExit(context, DeviceId, access, proof(), "de");
    expect(unscheduled.error == ClientApiError::RequestInProgress && !unscheduled.retryAfter &&
        server.requests().size() == 37U, "exit switch retried without a scheduling hint");

    std::stop_source stopped;
    api.setOperationControl({.stopToken = stopped.get_token()});
    problem["retry_after_seconds"] = 1U;
    server.enqueue(pending());
    QTimer stopTimer;
    stopTimer.setSingleShot(true);
    QObject::connect(&stopTimer, &QTimer::timeout, [&] { stopped.request_stop(); });
    stopTimer.start(50);
    const auto cancelled = api.selectExit(context, DeviceId, access, proof(), "de");
    expect(cancelled.error == ClientApiError::Cancelled && server.requests().size() == 38U,
        "exit switch posted again after cancellation");
}

#ifdef _WIN32
void exitSwitchFitsTheUdpHelperExchangeBudget()
{
    const QString path = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile executable(path);
    expect(executable.open(QIODevice::ReadOnly), "synthetic exit-switch UDP helper missing");
    const auto digest = QCryptographicHash::hash(executable.readAll(), QCryptographicHash::Sha256).toHex();
    executable.close();
    QtNetworkClientApi api({.baseUrl = "https://198.51.100.123:8443",
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .udpHelperPath = std::filesystem::path(path.toStdWString()),
        .udpHelperExpectedSha256 = digest.toStdString(),
        .trustMode = devour::client::ClientApiTrustMode::LeafSha256,
        .leafCertificateSha256 = std::string(64U, 'a')});
    auto context = mutationContext();
    const auto makeProof = [](const char marker) {
        return std::string(24U, marker) + "." + std::string(24U, 'b') + "." + std::string(32U, 'c');
    };
    unsigned refreshed = 0;
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> {
        ++refreshed;
        return makeProof('F');
    };
    const auto result = api.selectExit(context, DeviceId, bytes(AccessToken), makeProof('P'), "de");
    expect(result.succeeded() && result.value->current == "de" && refreshed == 1U,
        "synthetic UDP exit switch could not deliver the initial request and follow-up within the helper limit");
}
#endif

void proxyAvailabilityErrorsDoNotRequireApplicationProblemBodies()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto context = mutationContext();
    for (const int status : {429, 500, 502, 503, 504}) {
        for (const auto contentType : {"text/plain", "text/html", ""}) {
            server.enqueue(jsonResponse(status, "Upstream unavailable",
                *contentType ? "<html>upstream unavailable</html>" : "", contentType));
            const auto result = client.completeEnrollment(context, ChallengeId, proof());
            expect(result.error == (status == 429 ? ClientApiError::RateLimited : ClientApiError::ServerUnavailable),
                "proxy status was hidden behind problem-body validation: " + std::to_string(status));
        }
    }
    server.enqueue(jsonResponse(401, "Unauthorized", "unauthorized", "text/plain"));
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::InvalidResponse,
        "plain proxy error invented an authenticated credential refusal");
}

void retryAfterHttpDatesAndInvalidOptionalMetadataPreserveResponses()
{
    LoopbackHttpServer server;
    auto api = makeClient(server);
    for (const auto value : {"Mon, 19 Oct 2026 12:00:00 GMT", "86401",
             "99999999999999999999999999999999999999999999", "not-a-date", "-1", ""}) {
        for (const int status : {429, 503}) {
            auto response = jsonResponse(status, "Unavailable", "upstream busy", "text/plain");
            response.headers.emplace_back("Retry-After", value);
            server.enqueue(std::move(response));
            expect(api.completeEnrollment(mutationContext(), ChallengeId, proof()).error ==
                (status == 429 ? ClientApiError::RateLimited : ClientApiError::ServerUnavailable),
                "optional Retry-After hid the HTTP status: " + std::string(value));
        }
    }

    auto context = mutationContext();
    unsigned regenerated = 0U;
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> {
        ++regenerated; return proof() + std::string(regenerated, 'r');
    };
    auto pending = jsonResponse(503, "Working", problemJson(503, "recovery_required"), "application/problem+json");
    // The actual HTTP IMF-fixdate form, with an authenticated Date baseline,
    // remains deterministic on a desktop whose wall clock is skewed.
    pending.headers.emplace_back("Retry-After", "Mon, 19 Oct 2026 12:00:00 GMT");
    pending.headers.emplace_back("Date", "Mon, 19 Oct 2026 12:00:00 GMT");
    server.enqueue(pending);
    server.enqueue(jsonResponse(200, "OK", completionJson()));
    expect(api.completeEnrollment(context, ChallengeId, proof()).succeeded() && regenerated == 1U,
        "standard Retry-After HTTP-date did not retry the bound recovery response");
    for (const auto date : {"Monday, 19-Oct-26 12:00:00 GMT", "Mon Oct 19 12:00:00 2026"}) {
        auto obsolete = pending;
        obsolete.headers[obsolete.headers.size() - 2].second = date;
        server.enqueue(std::move(obsolete));
        server.enqueue(jsonResponse(200, "OK", completionJson()));
        expect(api.completeEnrollment(context, ChallengeId, proof()).succeeded(),
            "recipient-compatible HTTP-date did not retry: " + std::string(date));
    }
    expect(regenerated == 3U, "HTTP-date recovery retry count changed");

    for (const auto value : {"86401", "99999999999999999999999999999999999999999999",
             "Tue, 20 Oct 2026 12:00:01 GMT"}) {
        auto delayed = pending;
        delayed.headers[delayed.headers.size() - 2].second = value;
        server.enqueue(std::move(delayed));
        api.setOperationControl({.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250)});
        const auto before = server.requests().size();
        expect(api.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::ProvisioningFailed &&
            server.requests().size() == before + 1U && regenerated == 3U,
            "large Retry-After was rejected, overflowed or restarted the operation budget");
    }
    api.setOperationControl({});
    auto invalid = pending;
    invalid.headers[invalid.headers.size() - 2].second = "unsupported";
    server.enqueue(invalid);
    expect(api.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::ProvisioningFailed &&
        regenerated == 3U, "invalid optional Retry-After destroyed a valid problem response");
    invalid.headers.emplace_back("Retry-After", "0");
    server.enqueue(std::move(invalid));
    expect(api.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::ProvisioningFailed,
        "ambiguous optional Retry-After fields destroyed a valid problem response");
}

void redirectsBoundsTimeoutAndStrictJsonFailClosed()
{
    LoopbackHttpServer server;
    auto client = makeClient(
        server, std::chrono::milliseconds(100), 1024U);
    const auto context = mutationContext();
    const auto enrollmentCode = bytes(EnrollmentCode);
    const std::string dpop = proof();

    ResponseSpec redirect{
        .status = 307,
        .reason = "Temporary Redirect",
        .headers = {{"Location", "/captured"}},
    };
    server.enqueue(std::move(redirect));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
                ClientApiError::InvalidResponse &&
            server.requests().size() == 1U,
        "redirect was followed or accepted");

    ResponseSpec oversized{
        .status = 200,
        .reason = "OK",
        .headers = {
            {"Content-Type", "application/json"},
            {"Content-Length", "2048"},
        },
        .addContentLength = false,
    };
    server.enqueue(std::move(oversized));
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::InvalidResponse,
        "oversized declared body was accepted");

    server.enqueue({
        .status = 200,
        .reason = "OK",
        .holdOpen = true,
    });
    expect(
        client.completeEnrollment(context, ChallengeId, dpop).error ==
            ClientApiError::RequestTimeout,
        "request deadline did not abort stalled response");

    server.enqueue(jsonResponse(
        200,
        "OK",
        "{\"challenge_id\":\"" + std::string(ChallengeId) +
            "\",\"challenge_id\":\"" + std::string(ChallengeId) +
            "\",\"nonce\":\"server_nonce_1234567890\","
            "\"expires_at\":\"2026-07-27T13:00:00Z\","
            "\"server_time\":\"2026-07-27T12:00:00Z\"}"));
    expect(
        client.createEnrollmentChallenge(
                  context, challengeRequest(enrollmentCode))
                .error == ClientApiError::InvalidResponse,
        "duplicate JSON key was accepted");

    server.enqueue(jsonResponse(
        200,
        "OK",
        challengeJson(),
        "text/plain"));
    expect(
        client.createEnrollmentChallenge(
                  context, challengeRequest(enrollmentCode))
                .error == ClientApiError::InvalidResponse,
        "wrong success content type was accepted");

    server.enqueue(jsonResponse(
        200,
        "OK",
        catalogJson(),
        "application/problem+json"));
    expect(
        client.fetchCatalog(
                  {.requestId = std::string(RequestId)})
                .error == ClientApiError::InvalidResponse,
        "wrong catalog success content type was accepted");

    ResponseSpec mismatchedEcho =
        jsonResponse(200, "OK", challengeJson());
    mismatchedEcho.headers.emplace_back(
        "X-Request-ID",
        "99999999-9999-4999-8999-999999999999");
    server.enqueue(std::move(mismatchedEcho));
    expect(
        client.createEnrollmentChallenge(
                  context, challengeRequest(enrollmentCode))
                .error == ClientApiError::InvalidResponse,
        "mismatched response request ID was accepted");

    ResponseSpec duplicateContentType =
        jsonResponse(200, "OK", challengeJson());
    duplicateContentType.headers.emplace_back(
        "Content-Type", "application/json");
    server.enqueue(std::move(duplicateContentType));
    expect(
        client.createEnrollmentChallenge(
                  context, challengeRequest(enrollmentCode))
                .error == ClientApiError::InvalidResponse,
        "duplicate response content type was accepted");

    const auto accessToken = bytes(AccessToken);
    server.enqueue({
        .status = 304,
        .reason = "Not Modified",
        .headers = {{"ETag", "unquoted-etag"}},
    });
    expect(
        client.fetchProfile(
                  {.requestId = std::string(RequestId)},
                  DeviceId,
                  accessToken,
                  dpop,
                  "\"profile-v1\"")
                .error == ClientApiError::InvalidResponse,
        "unquoted response ETag was accepted");

    const std::size_t beforeInvalid = server.requests().size();
    expect(
        client.fetchCatalog(
                  {
                      .requestId = std::string(RequestId),
                      .idempotencyKey = std::string(IdempotencyKey),
                  })
                    .error == ClientApiError::InvalidRequest &&
            server.requests().size() == beforeInvalid,
        "catalog mutation context reached the network");
    expect(
        client.completeEnrollment(
                  context, ChallengeId, "not-a-compact-proof")
                .error == ClientApiError::InvalidRequest &&
            server.requests().size() == beforeInvalid,
        "invalid proof reached the network");
    expect(
        client.fetchProfile(
                  {.requestId = std::string(RequestId)},
                  DeviceId,
                  accessToken,
                  dpop,
                  "unquoted-etag")
                .error == ClientApiError::InvalidRequest &&
            server.requests().size() == beforeInvalid,
        "invalid request ETag reached the network");
}

void cookiesAndInsecureConfigurationAreContained()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto context = mutationContext();
    const auto enrollmentCode = bytes(EnrollmentCode);

    ResponseSpec first =
        jsonResponse(200, "OK", challengeJson());
    first.headers.emplace_back(
        "Set-Cookie", "ambient=forbidden; Path=/");
    server.enqueue(std::move(first));
    expect(
        client.createEnrollmentChallenge(
                  context, challengeRequest(enrollmentCode))
            .succeeded(),
        "cookie-source response failed");

    server.enqueue(
        jsonResponse(200, "OK", challengeJson()));
    expect(
        client.createEnrollmentChallenge(
                  context, challengeRequest(enrollmentCode))
            .succeeded(),
        "second challenge failed");
    expect(
        !server.requests().back().headers.contains("cookie"),
        "ambient cookie was replayed");

    bool remoteHttpRejected = false;
    try {
        QtNetworkClientApi rejected({
            .baseUrl = "http://example.com",
            .allowInsecureLoopbackForTests = true,
        });
    } catch (const std::invalid_argument&) {
        remoteHttpRejected = true;
    }
    expect(
        remoteHttpRejected,
        "insecure non-loopback base URL was accepted");

    bool basePathRejected = false;
    try {
        QtNetworkClientApi rejected({
            .baseUrl = "https://api.devour.invalid/v1",
        });
    } catch (const std::invalid_argument&) {
        basePathRejected = true;
    }
    expect(
        basePathRejected,
        "ambiguous base URL path was accepted");

    bool zeroDeadlineRejected = false;
    try {
        QtNetworkClientApi rejected({
            .baseUrl = "https://api.devour.invalid",
            .requestDeadline = std::chrono::milliseconds::zero(),
        });
    } catch (const std::invalid_argument&) {
        zeroDeadlineRejected = true;
    }
    expect(
        zeroDeadlineRejected,
        "unbounded request deadline was accepted");

    for (const std::string version : {"0.3", "0.3.0\r\nInjected: true", "0.3.0-dev"}) {
        bool rejected = false;
        try {
            QtNetworkClientApi invalid({
                .baseUrl = "https://api.devour.invalid",
                .appVersion = version,
            });
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        expect(rejected, "invalid capability version was accepted");
    }

    QtNetworkClientApi legacy({
        .baseUrl = server.baseUrl(),
        .allowInsecureLoopbackForTests = true,
    });
    server.enqueue({.status = 304, .reason = "Not Modified"});
    const auto result = legacy.fetchProfile(
        {.requestId = std::string(RequestId)}, DeviceId, bytes(AccessToken),
        proof(), "\"legacy\"");
    expect(result.succeeded() &&
        !server.requests().back().headers.contains("x-devour-client-version"),
        "legacy composition accidentally advertised new binary capability");

    server.enqueue({.status = 304, .reason = "Not Modified"});
    const auto renewal = client.fetchProfile(
        {.requestId = std::string(RequestId), .requiredProfileVersion = 42U},
        DeviceId, bytes(AccessToken), proof(), "\"current\"");
    expect(renewal.succeeded() &&
        server.requests().back().headers.at("x-devour-profile-refresh") == "required" &&
        server.requests().back().headers.at("x-devour-profile-min-version") == "42",
        "lease freshness request lost its exact version fence");
    const auto count = server.requests().size();
    expect(!client.setProfileBootContext("malformed", 0U) &&
        !client.setProfileBootContext(std::string(64U, 'b'), std::nullopt) &&
        !client.setProfileBootContext({}, 0U) &&
        client.setProfileBootContext(std::string(64U, 'b'), 100001U),
        "boot nonce update validation failed");
    expect(!client.fetchProfile(
        {.requestId = std::string(RequestId), .requiredProfileVersion = 42U},
        DeviceId, bytes(AccessToken), proof(), {}).succeeded(),
        "freshness request reached server without ETag fence");
    expect(!client.fetchProfile(
        {.requestId = std::string(RequestId), .requiredProfileVersion = 0U},
        DeviceId, bytes(AccessToken), proof(), "\"current\"").succeeded() &&
        server.requests().size() == count,
        "zero freshness floor reached server");
    server.enqueue({.status = 304, .reason = "Not Modified"});
    expect(client.fetchProfile({.requestId = std::string(RequestId)}, DeviceId,
        bytes(AccessToken), proof(), "\"current\"").succeeded() &&
        server.requests().back().headers.at("x-devour-profile-boot-id") == std::string(64U, 'b'),
        "live capability nonce refresh was not propagated");
}

void requiredRouteNeverFallsBackToDirectHttp()
{
    LoopbackHttpServer server;
    QtNetworkClientApi client({.baseUrl = server.baseUrl(), .allowInsecureLoopbackForTests = true});
    expect(client.setTunnelRoute(true), "missing route should establish explicit fail-closed mode");
    const auto call = [&] {
        return client.fetchProfile({.requestId = std::string(RequestId)}, DeviceId,
            bytes(AccessToken), proof(), "\"current\"");
    };
    expect(call().error == ClientApiError::TransportFailure && server.requests().empty(),
        "required missing route fell back to direct HTTP");
    devour::agent::LocalAgentTunnelRoute invalid;
    expect(!client.setTunnelRoute(true, invalid) &&
        call().error == ClientApiError::TransportFailure && server.requests().empty(),
        "invalid route disabled fail-closed mode");
    expect(client.setTunnelRoute(false), "explicit direct bootstrap reset failed");
    server.enqueue({.status = 304, .reason = "Not Modified"});
    expect(call().succeeded() && server.requests().size() == 1U,
        "direct bootstrap changed after explicit route reset");
    expect(client.setTunnelRoute(true), "route requirement after direct request failed");
    expect(call().error == ClientApiError::TransportFailure && server.requests().size() == 1U,
        "existing direct manager connection bypassed later route requirement");
}

void boundResponsesRequireUnambiguousFraming()
{
    using devour::client::detail::hasBoundResponseFraming;
    expect(hasBoundResponseFraming(200, {{"Content-Length", "262144"}}) &&
        hasBoundResponseFraming(200, {{"Transfer-Encoding", "chunked"}}) &&
        hasBoundResponseFraming(204, {}) && hasBoundResponseFraming(304, {}),
        "framed or legitimate bodyless response rejected");
    expect(!hasBoundResponseFraming(200, {}) &&
        !hasBoundResponseFraming(200, {{"Content-Length", "1"}, {"content-length", "1"}}) &&
        !hasBoundResponseFraming(200, {{"Transfer-Encoding", "chunked"}, {"Transfer-Encoding", "chunked"}}) &&
        !hasBoundResponseFraming(200, {{"Content-Length", "1"}, {"Transfer-Encoding", "chunked"}}) &&
        !hasBoundResponseFraming(200, {{"Transfer-Encoding", "gzip, chunked"}}) &&
        !hasBoundResponseFraming(200, {{"Content-Length", "+1"}}) &&
        !hasBoundResponseFraming(200, {{"Content-Length", "1, 1"}}),
        "ambiguous or close-delimited response framing accepted");
}

void apiDiagnosticsAreCompleteNumericAndRedacted()
{
    QTemporaryDir temporary;
    expect(temporary.isValid(), "diagnostic test directory unavailable");
    const QString directory = QDir(temporary.path()).filePath(QStringLiteral("diagnostics"));
#ifdef _WIN32
    const std::filesystem::path nativeDirectory(directory.toStdWString());
#else
    const std::filesystem::path nativeDirectory(directory.toStdString());
#endif
    expect(devour::diagnostics::start({.directory = nativeDirectory}),
        "diagnostic test sink did not start");
    struct StopDiagnostics final {
        ~StopDiagnostics() { devour::diagnostics::stop(); }
    } stopDiagnostics;

    // Exercise all public operations, including both profile 200 and 304.
    allOperationsUseTheWireContract();
    LoopbackHttpServer server;
    auto client = makeClient(server, std::chrono::milliseconds(30));
    const auto access = bytes(AccessToken);
    const auto dpop = proof();
    server.enqueue(jsonResponse(401, "Unauthorized", problemJson(401, "replay_rejected"),
        "application/problem+json"));
    expect(client.completeEnrollment(mutationContext(), ChallengeId, dpop).error ==
            ClientApiError::ReplayRejected, "diagnostic problem fixture failed");
    expect(client.fetchProfile({}, DeviceId, access, dpop, "\"private-etag-marker\"").error ==
            ClientApiError::InvalidRequest, "diagnostic prevalidation fixture failed");
    expect(client.setTunnelRoute(true), "diagnostic route fixture failed");
    expect(client.fetchProfile({.requestId = std::string(RequestId)}, DeviceId, access, dpop,
        "\"private-etag-marker\"").error == ClientApiError::TransportFailure,
        "diagnostic required-route fixture failed");
    expect(client.setTunnelRoute(false), "diagnostic direct reset failed");
    server.enqueue({.holdOpen = true});
    expect(client.fetchCatalog({.requestId = std::string(RequestId)}).error ==
            ClientApiError::RequestTimeout, "diagnostic deadline fixture failed");
    server.enqueue(jsonResponse(200, "OK", "{\"private-body-marker\":true}"));
    expect(client.completeEnrollment(mutationContext(), ChallengeId, dpop).error ==
            ClientApiError::InvalidResponse, "diagnostic strict parsing fixture failed");

    const devour::agent::LocalAgentTunnelRoute unusableRoute{
        .selection = {std::string(ProfileId), std::string(DeviceId), 1U, std::string(ChallengeId)},
        .interfaceId = (std::numeric_limits<std::uint64_t>::max)(),
        .sourceAddresses = {"10.77.0.2"}, .dnsServers = {"10.77.0.1"},
    };
    expect(client.setTunnelRoute(true, unusableRoute), "diagnostic available route fixture failed");
    expect(client.fetchProfile({.requestId = std::string(RequestId)}, DeviceId, access, dpop,
        "\"private-etag-marker\"").error == ClientApiError::TransportFailure,
        "diagnostic loopback-origin rejection fixture failed");
    QtNetworkClientApi noInterface({.baseUrl = "https://private-origin-marker.invalid"});
    expect(noInterface.setTunnelRoute(true, unusableRoute), "diagnostic native route fixture failed");
    expect(noInterface.fetchProfile({.requestId = std::string(RequestId)}, DeviceId, access, dpop,
        "\"private-etag-marker\"").error == ClientApiError::TransportFailure,
        "diagnostic native binding rejection fixture failed");

    // stop() joins the writer and flushes the bounded queue, not a timing sleep.
    devour::diagnostics::stop();
    QByteArray encoded;
    const QDir logs(directory);
    for (const auto& filename : logs.entryList({QStringLiteral("*.jsonl")}, QDir::Files, QDir::Name)) {
        QFile file(logs.filePath(filename));
        expect(file.open(QIODevice::ReadOnly), "diagnostic test log could not be opened");
        encoded.append(file.readAll());
    }
    expect(!encoded.isEmpty(), "diagnostic sink did not flush records");
    for (const auto value : {RequestId, IdempotencyKey, ChallengeId, PairingId, DeviceId, ProfileId,
             RefreshFamilyId, OperationId, EncryptionKeyId, EnrollmentCode, AccessToken, RefreshCredential,
             std::string_view("ABCDEF0123456789ABCDEF0123456789ABCDEF01"),
             std::string_view("private-etag-marker"), std::string_view("private-body-marker"),
             std::string_view("private-origin-marker"), std::string_view("server_nonce_1234567890"),
             std::string_view("127.0.0.1"), std::string_view("10.77.0."),
             std::string_view("http://"), std::string_view("https://"),
             std::string_view("Authorization"), std::string_view("DPoP")}) {
        expect(!encoded.contains(QByteArray(value.data(), static_cast<qsizetype>(value.size()))),
            "diagnostic log exposed a fixture secret, identifier, address or payload");
    }
    expect(!encoded.contains(QByteArray::fromStdString(dpop)), "diagnostic log exposed proof bytes");

    std::vector<Json> records;
    for (const auto& line : encoded.split('\n')) {
        if (line.trimmed().isEmpty()) { continue; }
        records.push_back(Json::parse(line.toStdString()));
    }
    std::ranges::sort(records, [](const auto& left, const auto& right) {
        return left.at("sequence").template get<std::uint64_t>() <
            right.at("sequence").template get<std::uint64_t>();
    });
    const std::array<std::uint64_t, 20> operations{1, 2, 3, 4, 5, 5, 6, 7,
        13, 14, 15, 16, 17, 3, 5, 5, 1, 3, 5, 5};
    const std::array<std::uint64_t, 20> statuses{200, 200, 200, 200, 200, 304, 202, 200,
        200, 202, 200, 200, 200, 401, 0, 0, 0, 200, 0, 0};
    const std::array<std::uint64_t, 20> errors{0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0,
        static_cast<std::uint64_t>(ClientApiError::ReplayRejected),
        static_cast<std::uint64_t>(ClientApiError::InvalidRequest),
        static_cast<std::uint64_t>(ClientApiError::TransportFailure),
        static_cast<std::uint64_t>(ClientApiError::RequestTimeout),
        static_cast<std::uint64_t>(ClientApiError::InvalidResponse),
        static_cast<std::uint64_t>(ClientApiError::TransportFailure),
        static_cast<std::uint64_t>(ClientApiError::TransportFailure)};
    const std::array<std::uint64_t, 20> routes{1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 0, 2, 1, 1, 3, 4};
    expect(records.size() == operations.size() * 3U,
        "API diagnostic start/route/result records were missing or duplicated");
    for (std::size_t index = 0; index < operations.size(); ++index) {
        const auto& started = records[index * 3U];
        const auto& route = records[index * 3U + 1U];
        const auto& result = records[index * 3U + 2U];
        expect(started.at("event") == "api_request_started" &&
            route.at("event") == "tunnel_route_selected" && result.at("event") == "api_request_result",
            "API diagnostic event ordering drifted");
        const auto& fields = result.at("fields");
        expect(fields.at("operation") == operations[index] && fields.at("http_status") == statuses[index] &&
            fields.at("api_error") == errors[index] && fields.at("success") == (errors[index] == 0 ? 1 : 0) &&
            route.at("fields").at("error") == routes[index] &&
            fields.at("route_required") == (index == 15 || index >= 18 ? 1 : 0) &&
            fields.at("route_available") == (index >= 18 ? 1 : 0),
            "API diagnostic outcome mismatch at operation " + std::to_string(index));
        for (const auto* event : {&started, &route, &result}) {
            for (const auto& value : event->at("fields")) {
                expect(value.is_number_unsigned(), "API diagnostic field was not numeric public state");
            }
        }
    }
    const std::string durationField(devour::diagnostics::fieldName(
        devour::diagnostics::Field::DurationMilliseconds));
    expect(records[16U * 3U + 2U].at("fields").at(durationField).get<std::uint64_t>() > 0U,
        "API timeout duration was not captured");
}

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
devour::agent::LocalAgentTunnelRoute loopbackRoute()
{
    for (const auto& device : QNetworkInterface::allInterfaces()) {
        for (const auto& address : device.addressEntries()) {
            if (address.ip() != QHostAddress::LocalHost) { continue; }
            std::uint64_t identity = static_cast<std::uint64_t>(device.index());
#ifdef _WIN32
            NET_LUID luid{};
            expect(ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(device.index()), &luid) == NO_ERROR,
                "could not resolve test loopback LUID");
            identity = luid.Value;
#endif
            return {.selection = {std::string(ProfileId), std::string(DeviceId), 1U, std::string(ChallengeId)},
                .interfaceId = identity, .sourceAddresses = {"127.0.0.1"}, .dnsServers = {"127.0.0.1"}};
        }
    }
    throw std::runtime_error("native loopback interface was not enumerated");
}

enum class DnsFault { None, Alias, WrongId, WrongQuestion, Truncated, CompressionCycle,
    UnrelatedOwner, ConflictingAlias, TrailingBytes };

QByteArray dnsResponse(const QByteArray& query, const DnsFault fault)
{
    expect(query.size() >= 17, "bound DNS query truncated");
    QByteArray response = query;
    response[2] = static_cast<char>(0x81);
    response[3] = char{0x00};
    response[7] = char{1};
    if (fault == DnsFault::Alias || fault == DnsFault::ConflictingAlias) {
        response[7] = char{2};
        response.append(QByteArray::fromHex("c00c000500010000001e0009"));
        const auto aliasOffset = response.size();
        response.append(QByteArray::fromHex("06746172676574c00c"));
        if (fault == DnsFault::Alias) {
            response.append(static_cast<char>(0xc0U | (static_cast<unsigned>(aliasOffset) >> 8U)));
            response.append(static_cast<char>(aliasOffset & 255));
        } else { response.append(QByteArray::fromHex("c00c")); }
    } else if (fault == DnsFault::UnrelatedOwner) {
        response.append(QByteArray::fromHex("056f7468657207696e76616c696400"));
    } else if (fault == DnsFault::CompressionCycle) {
        const auto self = response.size();
        response.append(static_cast<char>(0xc0U | (static_cast<unsigned>(self) >> 8U)));
        response.append(static_cast<char>(self & 255));
    } else { response.append(QByteArray::fromHex("c00c")); }
    response.append(QByteArray::fromHex("000100010000001e00047f000001"));
    if (fault == DnsFault::WrongId) { response[0] = static_cast<char>(response[0] ^ 1); }
    if (fault == DnsFault::WrongQuestion) { response[13] = 'z'; }
    if (fault == DnsFault::Truncated) { response[2] = static_cast<char>(0x83); }
    if (fault == DnsFault::TrailingBytes) { response.append('x'); }
    return response;
}

QByteArray dnsAddressResponse(const QByteArray& query, const QList<QHostAddress>& candidates,
    const bool refused = false)
{
    expect(query.size() >= 17, "multi-address DNS fixture received a truncated query");
    const auto type = (static_cast<quint16>(static_cast<unsigned char>(query[query.size() - 4])) << 8U) |
        static_cast<unsigned char>(query[query.size() - 3]);
    QByteArray response = query;
    response[2] = static_cast<char>(0x81);
    response[3] = refused ? char{5} : char{0};
    unsigned count = 0;
    if (!refused) for (const auto& address : candidates) {
        if (type == 1U && address.protocol() == QAbstractSocket::IPv4Protocol) {
            response.append(QByteArray::fromHex("c00c000100010000001e0004"));
            const auto ipv4 = address.toIPv4Address();
            for (const int shift : {24, 16, 8, 0}) response.append(static_cast<char>((ipv4 >> shift) & 255U));
            ++count;
        } else if (type == 28U && address.protocol() == QAbstractSocket::IPv6Protocol) {
            response.append(QByteArray::fromHex("c00c001c00010000001e0010"));
            const auto ipv6 = address.toIPv6Address();
            response.append(reinterpret_cast<const char*>(ipv6.c), 16);
            ++count;
        }
    }
    response[6] = static_cast<char>(count >> 8U);
    response[7] = static_cast<char>(count & 255U);
    return response;
}

QByteArray fetchThroughProxy(devour::client::QtTunnelBoundProxy& proxy, const QUrl& origin,
    const bool expectSuccess, const int deadlineMilliseconds = 3000)
{
    expect(proxy.ready(), "retrying bound proxy was not ready");
    QNetworkAccessManager manager;
    manager.setProxy(proxy.proxy());
    QNetworkRequest request(origin);
    request.setRawHeader("Connection", "close");
    auto* reply = manager.get(request);
    reply->setReadBufferSize(65536);
    QEventLoop loop;
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { reply->abort(); });
    deadline.start(deadlineMilliseconds);
    if (!reply->isFinished()) loop.exec();
    const auto error = reply->error();
    const auto bytes = reply->readAll();
    delete reply;
    expect(expectSuccess ? error == QNetworkReply::NoError : error != QNetworkReply::NoError,
        "bound candidate retry had the wrong HTTP result: " + std::to_string(static_cast<int>(error)));
    return bytes;
}

void boundProxyUsesBackupDnsAfterSilenceOrRefusal()
{
    for (const bool refused : {false, true}) {
        LoopbackHttpServer server;
        server.enqueue({.status = 200, .body = "backup-dns-response"});
        QUdpSocket first, backup;
        first.setProxy(QNetworkProxy::NoProxy); backup.setProxy(QNetworkProxy::NoProxy);
        expect(first.bind(QHostAddress::LocalHost, 0) &&
            backup.bind(QHostAddress(QStringLiteral("127.0.0.2")), first.localPort()),
            "two real DNS fixture sockets could not bind the same signed DNS port");
        unsigned firstQueries = 0U, backupQueries = 0U;
        QObject::connect(&first, &QUdpSocket::readyRead, &first, [&] {
            while (first.hasPendingDatagrams()) {
                const auto packet = first.receiveDatagram(4096);
                ++firstQueries;
                expect(packet.senderAddress() == QHostAddress::LocalHost,
                    "first DNS query escaped the captured source binding");
                if (refused) {
                    const auto response = dnsAddressResponse(packet.data(), {}, true);
                    expect(first.writeDatagram(response, packet.senderAddress(), packet.senderPort()) == response.size(),
                        "first DNS refusal could not be sent");
                } // Silence is real: the datagram is consumed and no response sent.
            }
        });
        QObject::connect(&backup, &QUdpSocket::readyRead, &backup, [&] {
            while (backup.hasPendingDatagrams()) {
                const auto packet = backup.receiveDatagram(4096);
                ++backupQueries;
                expect(packet.senderAddress() == QHostAddress::LocalHost,
                    "backup DNS query escaped the captured source binding");
                const auto response = dnsAddressResponse(packet.data(), {QHostAddress::LocalHost});
                expect(backup.writeDatagram(response, packet.senderAddress(), packet.senderPort()) == response.size(),
                    "backup DNS answer could not be sent");
            }
        });
        auto route = loopbackRoute();
        route.dnsServers = {"127.0.0.1", "127.0.0.2"};
        QUrl origin(QString::fromStdString(server.baseUrl())); origin.setHost(QStringLiteral("api.invalid"));
        const auto started = std::chrono::steady_clock::now();
        devour::client::QtTunnelBoundProxy proxy(route, origin, true, first.localPort(),
            started + std::chrono::seconds(2));
        expect(fetchThroughProxy(proxy, origin, true) == "backup-dns-response" &&
            firstQueries >= 1U && backupQueries >= 1U && server.requests().size() == 1U &&
            std::chrono::steady_clock::now() - started < std::chrono::seconds(2),
            "silent/refused first signed DNS prevented the working backup within the original budget");
    }
}

void boundProxyTriesRemainingAddressesAndSharesTheDeadline()
{
    LoopbackHttpServer server; // Listens only on 127.0.0.1, so 127.0.0.2 is refused.
    server.enqueue({.status = 200, .body = "second-address-response"});
    QUdpSocket dns;
    dns.setProxy(QNetworkProxy::NoProxy);
    expect(dns.bind(QHostAddress::LocalHost, 0), "multi-address DNS fixture could not bind");
    unsigned dnsQueries = 0U;
    QObject::connect(&dns, &QUdpSocket::readyRead, &dns, [&] {
        while (dns.hasPendingDatagrams()) {
            const auto packet = dns.receiveDatagram(4096); ++dnsQueries;
            const auto response = dnsAddressResponse(packet.data(),
                {QHostAddress(QStringLiteral("127.0.0.2")), QHostAddress::LocalHost});
            expect(dns.writeDatagram(response, packet.senderAddress(), packet.senderPort()) == response.size(),
                "multi-address DNS answer could not be sent");
        }
    });
    QUrl origin(QString::fromStdString(server.baseUrl())); origin.setHost(QStringLiteral("api.invalid"));
    auto route = loopbackRoute();
    devour::client::QtTunnelBoundProxy proxy(route, origin, true, dns.localPort(),
        std::chrono::steady_clock::now() + std::chrono::seconds(2));
    expect(fetchThroughProxy(proxy, origin, true) == "second-address-response" &&
        dnsQueries == 1U && server.requests().size() == 1U,
        "a refused first resolved IP discarded the working second IP");

    QUdpSocket silent;
    silent.setProxy(QNetworkProxy::NoProxy);
    expect(silent.bind(QHostAddress::LocalHost, 0), "deadline DNS fixture could not bind");
    unsigned silentQueries = 0U;
    QObject::connect(&silent, &QUdpSocket::readyRead, &silent, [&] {
        while (silent.hasPendingDatagrams()) { silent.receiveDatagram(4096); ++silentQueries; }
    });
    route.dnsServers = {"127.0.0.1", "127.0.0.2"};
    const auto started = std::chrono::steady_clock::now();
    devour::client::QtTunnelBoundProxy bounded(route, origin, true, silent.localPort(),
        started + std::chrono::milliseconds(180));
    expect(bounded.ready(), "deadline fixture proxy was not ready");
    // Observe this byte transport's deadline directly. QNetworkAccessManager
    // has its own SOCKS retry/HTTP lifetime; production also supplies its
    // absolute reply timer, whereas the generic HTTP helper has a 3s guard.
    QTcpSocket socks;
    socks.setProxy(QNetworkProxy::NoProxy);
    const auto settings = bounded.proxy();
    QEventLoop loop;
    QTimer guard;
    guard.setSingleShot(true);
    int phase = 0;
    QByteArray handshake;
    bool proxyClosed = false, unexpectedReply = false, guardExpired = false;
    int socketError = 0;
    QObject::connect(&socks, &QTcpSocket::connected, &loop, [&] {
        socks.write(QByteArray::fromHex("050102"));
    });
    QObject::connect(&socks, &QTcpSocket::readyRead, &loop, [&] {
        handshake.append(socks.readAll());
        while (phase < 2 && handshake.size() >= 2) {
            const auto expected = QByteArray::fromHex(phase == 0 ? "0502" : "0100");
            if (!handshake.startsWith(expected)) { unexpectedReply = true; loop.quit(); return; }
            handshake.remove(0, 2);
            if (phase++ == 0) {
                const auto user = settings.user().toLatin1(), password = settings.password().toLatin1();
                QByteArray authenticate(1, char{1});
                authenticate.append(static_cast<char>(user.size())); authenticate.append(user);
                authenticate.append(static_cast<char>(password.size())); authenticate.append(password);
                socks.write(authenticate);
            } else {
                const auto host = QUrl::toAce(origin.host());
                QByteArray connect = QByteArray::fromHex("05010003");
                connect.append(static_cast<char>(host.size())); connect.append(host);
                const auto port = static_cast<quint16>(origin.port());
                connect.append(static_cast<char>(port >> 8U)); connect.append(static_cast<char>(port & 255U));
                socks.write(connect);
            }
        }
        // No resolver answered, so even a SOCKS success without HTTP would
        // violate the captured-route boundary.
        if (phase == 2 && !handshake.isEmpty()) { unexpectedReply = true; loop.quit(); }
    });
    QObject::connect(&socks, &QTcpSocket::disconnected, &loop, [&] { proxyClosed = true; loop.quit(); });
    QObject::connect(&socks, &QTcpSocket::errorOccurred, &loop, [&](const QAbstractSocket::SocketError error) {
        socketError = static_cast<int>(error);
        if (socks.state() == QAbstractSocket::UnconnectedState) loop.quit();
    });
    QObject::connect(&guard, &QTimer::timeout, &loop, [&] { guardExpired = true; loop.quit(); });
    guard.start(3000);
    socks.connectToHost(QHostAddress::LocalHost, settings.port());
    loop.exec();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    expect(proxyClosed && !unexpectedReply && !guardExpired && phase == 2 && silentQueries >= 1U &&
        server.requests().size() == 1U && elapsed < 600,
        "candidate deadline failure: elapsed_ms=" + std::to_string(elapsed) +
            ", dns_queries=" + std::to_string(silentQueries) +
            ", http_requests=" + std::to_string(server.requests().size()) +
            ", socks_phase=" + std::to_string(phase) + ", proxy_closed=" + std::to_string(proxyClosed) +
            ", unexpected_reply=" + std::to_string(unexpectedReply) +
            ", guard_expired=" + std::to_string(guardExpired) + ", socket_error=" + std::to_string(socketError));
}

void boundProxyTriesBothFamiliesBeforeTheWorkingIpv4Address()
{
    auto route = loopbackRoute();
    bool ownsIpv6 = false;
    for (const auto& device : QNetworkInterface::allInterfaces()) {
        const bool ownsIpv4 = std::ranges::any_of(device.addressEntries(), [](const auto& entry) {
            return entry.ip() == QHostAddress::LocalHost;
        });
        if (ownsIpv4) ownsIpv6 = std::ranges::any_of(device.addressEntries(), [](const auto& entry) {
            return entry.ip() == QHostAddress::LocalHostIPv6;
        });
        if (ownsIpv6) break;
    }
    expect(ownsIpv6, "dual-family fixture requires ::1 on the captured loopback interface");
    route.sourceAddresses.push_back("::1");
    LoopbackHttpServer server;
    server.enqueue({.status = 200, .body = "dual-family-response"});
    QUdpSocket dns;
    dns.setProxy(QNetworkProxy::NoProxy);
    expect(dns.bind(QHostAddress::LocalHost, 0), "dual-family DNS fixture could not bind");
    unsigned aQueries = 0U, aaaaQueries = 0U;
    QObject::connect(&dns, &QUdpSocket::readyRead, &dns, [&] {
        while (dns.hasPendingDatagrams()) {
            const auto packet = dns.receiveDatagram(4096);
            const auto query = packet.data();
            expect(query.size() >= 17, "dual-family fixture query truncated");
            if (static_cast<unsigned char>(query[query.size() - 3]) == 1U) ++aQueries;
            else if (static_cast<unsigned char>(query[query.size() - 3]) == 28U) ++aaaaQueries;
            const auto response = dnsAddressResponse(query, {QHostAddress(QStringLiteral("127.0.0.2")),
                QHostAddress::LocalHost, QHostAddress::LocalHostIPv6});
            expect(dns.writeDatagram(response, packet.senderAddress(), packet.senderPort()) == response.size(),
                "dual-family DNS answer could not be sent");
        }
    });
    QUrl origin(QString::fromStdString(server.baseUrl())); origin.setHost(QStringLiteral("api.invalid"));
    // Both 127.0.0.2 and ::1 refuse this IPv4-only listener's port. The queue
    // must survive those two connection errors before using 127.0.0.1.
    devour::client::QtTunnelBoundProxy proxy(route, origin, true, dns.localPort(),
        std::chrono::steady_clock::now() + std::chrono::seconds(2));
    expect(fetchThroughProxy(proxy, origin, true) == "dual-family-response" &&
        aQueries == 1U && aaaaQueries == 1U && server.requests().size() == 1U,
        "dual-family DNS results or failed IPv6 connection discarded the reachable IPv4 candidate");
}

void boundProxyKeepsQtHttpAndRejectsDnsConfusion()
{
    for (const auto fault : {DnsFault::None, DnsFault::Alias, DnsFault::WrongId,
             DnsFault::WrongQuestion, DnsFault::Truncated, DnsFault::CompressionCycle,
             DnsFault::UnrelatedOwner, DnsFault::ConflictingAlias, DnsFault::TrailingBytes}) {
        LoopbackHttpServer server;
        const QByteArray expectedBody = fault == DnsFault::None
            ? QByteArray(256 * 1024, 'b') : QByteArray("bound-response");
        server.enqueue({.status = 200, .body = expectedBody});
        QUdpSocket dns;
        dns.setProxy(QNetworkProxy::NoProxy);
        expect(dns.bind(QHostAddress::LocalHost, 0), "test DNS listener unavailable");
        int dnsRequests = 0;
        QObject::connect(&dns, &QUdpSocket::readyRead, &dns, [&] {
            while (dns.hasPendingDatagrams()) {
                const auto packet = dns.receiveDatagram(4096);
                ++dnsRequests;
                const auto response = dnsResponse(packet.data(), fault);
                expect(dns.writeDatagram(response, packet.senderAddress(), packet.senderPort()) == response.size(),
                    "test DNS response write failed");
            }
        });
        QUrl origin(QString::fromStdString(server.baseUrl()));
        origin.setHost(QStringLiteral("api.invalid"));
        devour::client::QtTunnelBoundProxy proxy(loopbackRoute(), origin, true, dns.localPort());
        expect(proxy.ready(), "native bound test proxy not ready");
        QNetworkAccessManager manager;
        manager.setProxy(proxy.proxy());
        QNetworkRequest request(origin);
        request.setRawHeader("Connection", "close");
        auto* reply = manager.get(request);
        // Match the actual API contract: every acceptable body fits in this
        // bounded reply buffer. The proxy itself still uses only 64 KiB queues.
        reply->setReadBufferSize(static_cast<qint64>(
            QtNetworkClientApiConfiguration{}.maximumResponseBytes) + 1);
        QEventLoop loop;
        QTimer deadline;
        QTimer slowReader;
        QByteArray received;
        unsigned readerTicks = 0;
        const bool valid = fault == DnsFault::None || fault == DnsFault::Alias;
        QObject::connect(&slowReader, &QTimer::timeout, &loop, [&] {
            ++readerTicks;
            received.append(reply->read(16384));
        });
        slowReader.start(2);
        deadline.setSingleShot(true);
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&] {
            reply->abort();
        });
        deadline.start(valid ? 10000 : 1500);
        if (!reply->isFinished()) { loop.exec(); }
        slowReader.stop();
        received.append(reply->readAll());
        expect(dnsRequests >= 1, "proxy bypassed bound DNS resolution");
        expect(valid ? (reply->error() == QNetworkReply::NoError && received == expectedBody &&
                server.requests().size() == 1U) :
            (reply->error() != QNetworkReply::NoError && server.requests().empty()),
            "bound proxy DNS/HTTP result mismatch, case=" + std::to_string(static_cast<int>(fault)) +
                ", error=" + std::to_string(static_cast<int>(reply->error())) +
                ", dns=" + std::to_string(dnsRequests) +
                ", http=" + std::to_string(server.requests().size()) +
                ", bytes=" + std::to_string(received.size()) +
                ", reader_ticks=" + std::to_string(readerTicks));
        delete reply;
    }
}

void directLargeBodySlowReaderControl()
{
    LoopbackHttpServer server;
    const QByteArray expectedBody(256 * 1024, 'b');
    server.enqueue({.status = 200, .body = expectedBody});
    QNetworkAccessManager manager;
    manager.setProxy(QNetworkProxy::NoProxy);
    auto* reply = manager.get(QNetworkRequest(QUrl(QString::fromStdString(server.baseUrl()))));
    reply->setReadBufferSize(static_cast<qint64>(
        QtNetworkClientApiConfiguration{}.maximumResponseBytes) + 1);
    QEventLoop loop;
    QTimer deadline;
    QTimer slowReader;
    QByteArray received;
    unsigned readerTicks = 0;
    QObject::connect(&slowReader, &QTimer::timeout, &loop, [&] {
        ++readerTicks;
        received.append(reply->read(16384));
    });
    slowReader.start(2);
    deadline.setSingleShot(true);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { reply->abort(); });
    deadline.start(10000);
    if (!reply->isFinished()) { loop.exec(); }
    slowReader.stop();
    received.append(reply->readAll());
    expect(reply->error() == QNetworkReply::NoError && received == expectedBody,
        "direct slow-reader control failed, bytes=" + std::to_string(received.size()) +
            ", reader_ticks=" + std::to_string(readerTicks));
    delete reply;
}

void proxyAuthenticationOriginAndMissingInterfaceFailClosed()
{
    LoopbackHttpServer server;
    QUrl origin(QString::fromStdString(server.baseUrl()));
    origin.setHost(QStringLiteral("api.invalid"));
    auto route = loopbackRoute();
    route.interfaceId = (std::numeric_limits<std::uint64_t>::max)();
    devour::client::QtTunnelBoundProxy missing(route, origin, true);
    expect(!missing.ready(), "missing interface produced a usable proxy");
    devour::client::QtTunnelBoundProxy loopbackForbidden(loopbackRoute(), origin);
    expect(!loopbackForbidden.ready(), "production proxy accepted a loopback route");
    for (const bool wrongPassword : {true, false}) {
        devour::client::QtTunnelBoundProxy proxy(loopbackRoute(), origin, true);
        expect(proxy.ready(), "proxy setup failed");
        auto settings = proxy.proxy();
        if (wrongPassword) { settings.setPassword(QStringLiteral("wrong")); }
        else { origin.setHost(QStringLiteral("different.invalid")); }
        QNetworkAccessManager manager;
        manager.setProxy(settings);
        auto* reply = manager.get(QNetworkRequest(origin));
        QEventLoop loop;
        QTimer deadline;
        deadline.setSingleShot(true);
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { reply->abort(); });
        deadline.start(500);
        if (!reply->isFinished()) { loop.exec(); }
        expect(reply->error() != QNetworkReply::NoError && server.requests().empty(),
            "proxy accepted wrong authentication or a different origin");
        delete reply;
    }
}
#endif

[[nodiscard]] std::string metadataTag(const Json& document)
{
    const auto canonical = document.dump(-1, ' ', true);
    std::array<unsigned char, 32> digest{};
    unsigned int size = 0;
    expect(EVP_Digest(canonical.data(), canonical.size(), digest.data(), &size,
        EVP_sha256(), nullptr) == 1 && size == digest.size(), "metadata digest failed");
    return "\"" + QByteArray(reinterpret_cast<const char*>(digest.data()),
        static_cast<qsizetype>(digest.size())).toHex().toStdString() + "\"";
}

[[nodiscard]] QByteArray w1FixtureBytes(const QString& name)
{
    const QDir fixtureDir(QString::fromUtf8(DEVOUR_W1_FIXTURE_DIR));
    QFile input(fixtureDir.filePath(name));
    expect(input.open(QIODevice::ReadOnly), "public W1 fixture unavailable: " + name.toStdString());
    const auto content = input.readAll();
    expect(!content.isEmpty(), "public W1 fixture is empty: " + name.toStdString());
    return content;
}

struct DiagnosticsFixture {
    std::string body;
    std::string idempotencyKey;
    std::string deviceId;
    QByteArray receipt;
};

[[nodiscard]] DiagnosticsFixture diagnosticsFixture()
{
    const auto metadata = Json::parse(w1FixtureBytes(
        QStringLiteral("diagnostics-ticket-golden-meta.json")).toStdString());
    return {.body = metadata.at("canonical_request_json").get<std::string>(),
        .idempotencyKey = metadata.at("idempotency_key").get<std::string>(),
        .deviceId = metadata.at("expected_audience").get<std::string>(),
        .receipt = w1FixtureBytes(QStringLiteral("diagnostics-ticket-golden.json"))};
}

void expectDiagnosticsRequest(const CapturedRequest& request, const DiagnosticsFixture& fixture)
{
    expect(request.method == "POST" && request.target == "/v1/diagnostics" &&
        request.body.toStdString() == fixture.body &&
        request.headers.at("authorization") == "DPoP " + std::string(AccessToken) &&
        request.headers.at("dpop") == proof() &&
        request.headers.at("x-request-id") == RequestId &&
        request.headers.at("idempotency-key") == fixture.idempotencyKey &&
        request.headers.at("accept") == "application/json" &&
        request.headers.at("content-type") == "application/json",
        "diagnostics POST authenticated bytes or stable caller key changed");
    for (const auto* header : {"if-none-match", "x-rb-subscription-schema", "x-devour-profile-refresh",
            "x-devour-profile-min-version", "x-devour-profile-boot-id", "x-devour-profile-boot-elapsed-ms"}) {
        expect(!request.headers.contains(header), "diagnostics POST inherited unrelated negotiation headers");
    }
}

void diagnosticsCreatedReceiptPreservesGoldenAndExactRequest()
{
    const auto fixture = diagnosticsFixture();
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId),
        .idempotencyKey = fixture.idempotencyKey};
    auto boundary = fixture.receipt;
    expect(boundary.size() < 32768, "diagnostics golden exceeds response boundary");
    boundary.append(QByteArray(32768 - boundary.size(), ' '));
    for (const auto& wire : std::array<QByteArray, 3>{fixture.receipt, boundary,
            QByteArray::fromStdString(Json::parse(fixture.receipt.toStdString()).dump(-1, ' ', true))}) {
        server.enqueue({.status = 201, .reason = "Created",
            .headers = {{"Content-Type", "application/json; charset=utf-8"}}, .body = wire});
        const auto result = client.submitDiagnostics(context, fixture.deviceId,
            token, proof(), fixture.body);
        expect(result.succeeded() && result.value->available &&
            result.value->signedReceipt == wire.toStdString(),
            "201 without ETag failed or exact untrusted receipt bytes changed");
        expectDiagnosticsRequest(server.requests().back(), fixture);
    }
    // The transport deliberately returns untrusted JSON; signed receipt kind,
    // audience, binding and freshness are checked by DiagnosticsContract.
    server.enqueue(jsonResponse(201, "Created", "{\"unverified\":true}"));
    const auto unverified = client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body);
    expect(unverified.succeeded() && unverified.value->signedReceipt == "{\"unverified\":true}",
        "transport began treating the 201 envelope as trusted evidence");
}

void diagnosticsAmbiguousUdpOutcomesNeverReplayOverHttps()
{
#ifdef _WIN32
    const auto fixture = diagnosticsFixture();
    const auto executable = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile binary(executable);
    expect(binary.open(QIODevice::ReadOnly), "valid diagnostics UDP fixture executable missing");
    const auto digest = QCryptographicHash::hash(binary.readAll(), QCryptographicHash::Sha256).toHex().toStdString();
    binary.close();
    const auto newClient = [&](const std::filesystem::path& helperPath) {
        return QtNetworkClientApi({.baseUrl = "https://198.51.100.123:8443", .requestDeadline = std::chrono::seconds(3),
            .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
            .udpHelperPath = helperPath, .udpHelperExpectedSha256 = digest,
            .trustMode = devour::client::ClientApiTrustMode::SpkiSha256,
            .spkiSha256 = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="});
    };
    for (const auto& [marker, expected] : std::array<std::pair<char, ClientApiError>, 2>{{
            {'J', ClientApiError::TransportFailure}, {'D', ClientApiError::RequestTimeout}}}) {
        auto client = newClient(std::filesystem::path(executable.toStdWString())); unsigned refreshed{};
        const ClientRequestContext context{.requestId = std::string(RequestId), .idempotencyKey = fixture.idempotencyKey,
            .freshDpopProof = [&](std::string_view token) -> std::optional<std::string> {
                expect(token == AccessToken, "diagnostics fallback substituted another token");
                ++refreshed; return std::nullopt; // Detect an attempted replay before any TCP/network IO.
            }};
        const auto original = std::string(24U, marker) + "." + std::string(24U, 'b') + "." + std::string(64U, 'c');
        const auto began = std::chrono::steady_clock::now();
        expect(client.submitDiagnostics(context, fixture.deviceId, bytes(AccessToken), original, fixture.body).error == expected &&
            refreshed == 0U && std::chrono::steady_clock::now() - began < std::chrono::seconds(2),
            "ambiguous diagnostics helper exit/deadline reached HTTPS proof regeneration or exhausted the full operation budget");
    }
    // An absent local helper proves no delivery. Keep the independent HTTPS
    // path eligible; a failing fresh-proof issuer stops it before network IO.
    QTemporaryDir absent; expect(absent.isValid(), "local non-delivery fixture root missing");
    auto client = newClient(std::filesystem::path(absent.filePath("absent-udp-helper.exe").toStdWString()));
    unsigned refreshed{};
    const ClientRequestContext context{.requestId = std::string(RequestId), .idempotencyKey = fixture.idempotencyKey,
        .freshDpopProof = [&](std::string_view) -> std::optional<std::string> { ++refreshed; return std::nullopt; }};
    expect(client.submitDiagnostics(context, fixture.deviceId, bytes(AccessToken), proof(), fixture.body).error ==
        ClientApiError::TransportFailure && refreshed == 1U, "diagnostics proven local non-delivery lost its safe HTTPS fallback");
#endif
}

void diagnosticsValidationRejectsPrivateAndNonCanonicalPackagesBeforeIo()
{
    const auto fixture = diagnosticsFixture();
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId),
        .idempotencyKey = fixture.idempotencyKey};
    const auto valid = Json::parse(fixture.body);
    std::vector<std::string> invalidBodies{valid.dump(2), fixture.body + " ",
        std::string(32769U, 'x'), "{}", "[]", "{\"consent\":true,\"consent\":true}"};
    for (const auto* privateField : {"ip", "logs", "device_id", "account", "endpoint", "token"}) {
        auto invalid = valid;
        invalid[privateField] = "PRIVATE-FIXTURE-SENTINEL";
        invalidBodies.push_back(invalid.dump(-1, ' ', true));
    }
    for (const auto& consent : std::array<Json, 3>{false, 1, "true"}) {
        auto invalid = valid;
        invalid["consent"] = consent;
        invalidBodies.push_back(invalid.dump(-1, ' ', true));
    }
    auto invalid = valid;
    invalid["protocol"] = "hysteria2";
    invalidBodies.push_back(invalid.dump(-1, ' ', true));
    invalid = valid;
    invalid["schema"] = 1.0;
    invalidBodies.push_back(invalid.dump(-1, ' ', true));
    invalid = valid;
    invalid["counters"]["rx_bytes"] = true;
    invalidBodies.push_back(invalid.dump(-1, ' ', true));
    invalid = valid;
    invalid["checks"][0]["duration_ms"] = -1;
    invalidBodies.push_back(invalid.dump(-1, ' ', true));
    invalid = valid;
    invalid["checks"][0]["error"] = "dns_failed"; // Success cannot claim an error.
    invalidBodies.push_back(invalid.dump(-1, ' ', true));
    for (const auto& body : invalidBodies) {
        expect(client.submitDiagnostics(context, fixture.deviceId, token, proof(), body).error ==
            ClientApiError::InvalidRequest, "unsafe or noncanonical diagnostics package reached transport");
    }
    for (const auto& key : std::array<std::string, 5>{std::string(15U, 'k'), std::string(129U, 'k'),
            "diagnostic invalid spaces", "diagnostic-invalid\r\nheader", "diagnostic-invalid/segment"}) {
        auto badContext = context;
        badContext.idempotencyKey = key;
        expect(client.submitDiagnostics(badContext, fixture.deviceId, token, proof(), fixture.body).error ==
            ClientApiError::InvalidRequest, "invalid diagnostics caller key reached transport");
    }
    auto badContext = context;
    badContext.requiredProfileVersion = 1U;
    expect(client.submitDiagnostics(badContext, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::InvalidRequest, "diagnostics accepted a profile freshness mutation context");
    badContext = context;
    badContext.requestId = "non-canonical-request-id";
    expect(client.submitDiagnostics(badContext, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::InvalidRequest &&
        client.submitDiagnostics(context, "non-canonical-device-id", token, proof(), fixture.body).error ==
        ClientApiError::InvalidRequest &&
        client.submitDiagnostics(context, fixture.deviceId, token, "invalid-proof", fixture.body).error ==
        ClientApiError::InvalidRequest, "diagnostics accepted invalid authentication context");
    QtNetworkClientApi smaller({.baseUrl = server.baseUrl(),
        .maximumRequestBytes = fixture.body.size() - 1U, .allowInsecureLoopbackForTests = true});
    expect(smaller.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::InvalidRequest && server.requests().empty(),
        "diagnostics ignored the caller request bound or performed prevalidation network I/O");
}

void diagnosticsStatusesErrorsAndResponseBoundsAreStrict()
{
    const auto fixture = diagnosticsFixture();
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId),
        .idempotencyKey = fixture.idempotencyKey};
    const auto submit = [&] { return client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body); };
    for (const int status : {200, 202, 204, 304}) {
        server.enqueue(jsonResponse(status, "Unexpected", status == 204 || status == 304 ? "" :
            fixture.receipt.toStdString()));
        expect(submit().error == ClientApiError::InvalidResponse,
            "diagnostics accepted a status other than Created");
    }
    server.enqueue({.status = 404, .reason = "Not Found"});
    auto count = server.requests().size();
    const auto unavailable = submit();
    expect(unavailable.succeeded() && !unavailable.value->available &&
        server.requests().size() == count + 1U, "diagnostics 404 triggered implicit retry or fallback");
    struct ProblemCase { int status; const char* code; ClientApiError expected; };
    for (const auto& item : std::array<ProblemCase, 8>{{
            {400, "invalid_diagnostics", ClientApiError::InvalidRequest},
            {400, "invalid_idempotency_key", ClientApiError::InvalidRequest},
            {401, "invalid_access_token", ClientApiError::Unauthorized},
            {409, "idempotency_conflict", ClientApiError::Conflict},
            {409, "request_in_progress", ClientApiError::RequestInProgress},
            {429, "diagnostics_daily_limit", ClientApiError::RateLimited},
            {429, "rate_limited", ClientApiError::RateLimited},
            {503, "service_unavailable", ClientApiError::ServerUnavailable}}}) {
        server.enqueue(jsonResponse(item.status, "Problem", problemJson(item.status, item.code),
            "application/problem+json"));
        count = server.requests().size();
        expect(submit().error == item.expected && server.requests().size() == count + 1U,
            "diagnostics problem mapping changed or silently resent the mutation");
    }
    server.enqueue(jsonResponse(409, "Conflict", problemJson(409, "request_in_progress", ChallengeId),
        "application/problem+json"));
    expect(submit().error == ClientApiError::InvalidResponse, "unbound diagnostics problem request-id accepted");
    server.enqueue(jsonResponse(429, "Rate Limited", problemJson(429, "request_in_progress"),
        "application/problem+json"));
    expect(submit().error == ClientApiError::InvalidResponse, "diagnostics problem code ignored its HTTP status");
    for (const auto& body : std::array<std::string, 5>{"", "[]", "null", "{\"a\":1,\"a\":2}", "{\"a\":NaN}"}) {
        server.enqueue(jsonResponse(201, "Created", body));
        expect(submit().error == ClientApiError::InvalidResponse, "invalid diagnostics receipt JSON accepted");
    }
    server.enqueue(jsonResponse(201, "Created", fixture.receipt.toStdString(), "text/plain"));
    expect(submit().error == ClientApiError::InvalidResponse, "non-JSON diagnostics receipt accepted");
    auto oversized = fixture.receipt;
    oversized.append(QByteArray(32769 - oversized.size(), ' '));
    for (const bool contentLength : {true, false}) {
        server.enqueue({.status = 201, .reason = "Created", .headers = {{"Content-Type", "application/json"}},
            .body = oversized, .addContentLength = contentLength});
        expect(submit().error == ClientApiError::InvalidResponse,
            "diagnostics receipt exceeded 32KiB via declared or streamed bytes");
    }
    server.enqueue({.status = 201, .reason = "Created", .headers = {{"Content-Type", "application/json"},
        {"Content-Length", "32769"}}, .body = fixture.receipt, .addContentLength = false});
    expect(submit().error == ClientApiError::InvalidResponse, "oversized declared receipt length accepted");
    auto smaller = makeClient(server, std::chrono::seconds(2), fixture.receipt.size() - 1U);
    server.enqueue({.status = 201, .reason = "Created", .headers = {{"Content-Type", "application/json"}},
        .body = fixture.receipt});
    expect(smaller.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::InvalidResponse, "diagnostics ignored the caller response bound");
}

void diagnosticsCancellationUsesTheOriginalAbsoluteDeadline()
{
    const auto fixture = diagnosticsFixture();
    LoopbackHttpServer server;
    auto client = makeClient(server, std::chrono::seconds(2));
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId),
        .idempotencyKey = fixture.idempotencyKey};
    std::stop_source stopped;
    stopped.request_stop();
    expect(client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body,
        {.stopToken = stopped.get_token()}).error == ClientApiError::Cancelled &&
        client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body,
            {.deadline = std::chrono::steady_clock::now() - std::chrono::milliseconds(1)}).error ==
        ClientApiError::RequestTimeout && server.requests().empty(),
        "pre-cancelled or expired diagnostics sent credentials");

    std::stop_source cancellation;
    QTimer cancelWhenPosted;
    cancelWhenPosted.setInterval(1);
    QObject::connect(&cancelWhenPosted, &QTimer::timeout, [&] {
        if (!server.requests().empty()) cancellation.request_stop();
    });
    server.enqueue({.holdOpen = true});
    cancelWhenPosted.start();
    const auto cancelStarted = std::chrono::steady_clock::now();
    const auto cancelled = client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body,
        {.stopToken = cancellation.get_token(), .deadline = cancelStarted + std::chrono::seconds(1)});
    cancelWhenPosted.stop();
    expect(cancelled.error == ClientApiError::Cancelled && server.requests().size() == 1U &&
        std::chrono::steady_clock::now() - cancelStarted < std::chrono::milliseconds(700),
        "in-flight diagnostics cancellation waited for the independent transport timeout");

    const auto originalDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    QEventLoop preparation;
    QTimer::singleShot(150, &preparation, &QEventLoop::quit);
    preparation.exec(); // Simulates time spent by the caller before this attempt.
    server.enqueue({.holdOpen = true});
    const auto attemptStarted = std::chrono::steady_clock::now();
    const auto expired = client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body,
        {.deadline = originalDeadline});
    expect(expired.error == ClientApiError::RequestTimeout && server.requests().size() == 2U &&
        std::chrono::steady_clock::now() - attemptStarted < std::chrono::milliseconds(210),
        "diagnostics reanchored the caller's original absolute deadline");

    auto shortClient = makeClient(server, std::chrono::milliseconds(50));
    server.enqueue({.holdOpen = true});
    const auto configuredStarted = std::chrono::steady_clock::now();
    expect(shortClient.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body,
        {.deadline = configuredStarted + std::chrono::seconds(2)}).error == ClientApiError::RequestTimeout &&
        server.requests().size() == 3U && std::chrono::steady_clock::now() - configuredStarted <
        std::chrono::milliseconds(500), "caller deadline extended the configured diagnostics transport ceiling");
}

[[nodiscard]] Json legacySubscriptionDocument()
{
    return {
        {"schema", 1},
        {"plan", {{"title", "Учебный тариф"}, {"titles", {{"ru", "Учебный тариф"},
            {"en", "Fixture plan"}, {"zh", "测试套餐"}, {"fr", "Forfait exemple"}, {"de", "Testtarif"}}}}},
        {"expires_at", "2026-10-11T12:00:00Z"},
        {"auto_renew", true},
        {"traffic", {{"used_bytes", 1073741824ULL}, {"limit_bytes", 10737418240ULL},
            {"device_used_bytes", 268435456ULL}}},
        {"as_of", "2026-10-08T12:00:00Z"},
    };
}

void expectSubscriptionRequest(const CapturedRequest& request, const bool signedSchema,
    const std::string_view requestedTag = {})
{
    expect(request.method == "GET" && request.target == "/v1/subscription" && request.body.isEmpty() &&
        request.headers.at("authorization") == "DPoP " + std::string(AccessToken) &&
        request.headers.at("dpop") == proof(), "subscription authenticated wire shape changed");
    expect(request.headers.contains("x-rb-subscription-schema") == signedSchema,
        "signed and legacy subscription negotiation were mixed");
    if (signedSchema) {
        expect(request.headers.at("x-rb-subscription-schema") == "2", "subscription did not request exact schema 2");
    }
    expect(request.headers.contains("if-none-match") == !requestedTag.empty(),
        "subscription conditional header was added or omitted");
    if (!requestedTag.empty()) {
        expect(request.headers.at("if-none-match") == requestedTag, "subscription conditional tag changed");
    }
}

void signedSubscriptionGoldenUsesSchemaTwoNegotiation()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const auto fixtureWire = w1FixtureBytes(QStringLiteral("subscription-golden.json"));
    const auto document = Json::parse(fixtureWire.toStdString());
    const auto metadata = Json::parse(w1FixtureBytes(QStringLiteral("subscription-golden-meta.json")).toStdString());
    const auto tag = metadata.at("expected_etag").get<std::string>();
    const auto audience = metadata.at("expected_audience").get<std::string>();
    expect(metadataTag(document) == tag, "server subscription golden canonical full ETag drifted");
    expect(document.at("expires_at") == "2026-10-08T12:05:00Z" &&
        document.at("subscription").at("expires_at") == "2026-10-11T12:00:00Z" &&
        document.at("subscription").at("grace_until") == "2026-10-12T12:00:00Z",
        "subscription golden no longer separates freshness from paid/grace deadlines");

    // Transport preserves the envelope. Signature, audience, freshness and
    // entitlement acceptance belong to the signed core/runtime tests.
    for (const auto& wire : std::array<QByteArray, 3>{fixtureWire,
            QByteArray::fromStdString(document.dump(-1, ' ', true)), QByteArray::fromStdString(document.dump(2))}) {
        server.enqueue({.headers = {{"Content-Type", "application/json; charset=utf-8"}, {"ETag", tag},
            {"X-RB-Config-Version", "999999999"}}, .body = wire});
        const auto result = client.fetchSignedResource(context, ClientSignedResource::Subscription,
            audience, token, proof(), {}, "unsupported-locale-is-not-a-subscription-query");
        expect(result.succeeded() && result.value->available &&
            result.value->status == ProfileFetchStatus::Modified && result.value->etag == tag &&
            result.value->document == wire.toStdString(), "subscription golden bytes or canonical ETag changed");
        expectSubscriptionRequest(server.requests().back(), true);
    }

    const auto unsignedTag = "\"" + metadata.at("canonical_unsigned_sha256").get<std::string>() + "\"";
    server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", unsignedTag}}, .body = fixtureWire});
    expect(client.fetchSignedResource(context, ClientSignedResource::Subscription,
        audience, token, proof(), {}).error == ClientApiError::InvalidResponse,
        "subscription ETag was bound to unsigned payload instead of complete signed envelope");
    auto alteredEnvelope = document;
    alteredEnvelope["signature"]["key_id"] = "different-public-fixture-key";
    server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", tag}},
        .body = QByteArray::fromStdString(alteredEnvelope.dump())});
    expect(client.fetchSignedResource(context, ClientSignedResource::Subscription,
        audience, token, proof(), {}).error == ClientApiError::InvalidResponse,
        "subscription signature envelope mutation retained an old ETag");
}

void signedSubscriptionCapabilityAndErrorsNeverFallBackImplicitly()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const auto legacy = legacySubscriptionDocument();
    for (const bool problemDocument : {false, true}) {
        server.enqueue(problemDocument
            ? jsonResponse(404, "Not Found", problemJson(404, "subscription_schema_unavailable"), "application/problem+json")
            : ResponseSpec{.status = 404, .reason = "Not Found", .body = "capability missing"});
        server.enqueue(jsonResponse(200, "OK", legacy.dump()));
        const auto before = server.requests().size();
        const auto missing = client.fetchSignedResource(context, ClientSignedResource::Subscription,
            DeviceId, token, proof(), {});
        expect(missing.succeeded() && !missing.value->available && server.requests().size() == before + 1U,
            "schema-2 404 triggered an implicit legacy request or became an error");
        expectSubscriptionRequest(server.requests().back(), true);
        const auto explicitLegacy = client.fetchSubscription(context, DeviceId, token, proof());
        expect(explicitLegacy.succeeded() && explicitLegacy.value->available &&
            server.requests().size() == before + 2U, "explicit legacy request did not remain separate");
        expectSubscriptionRequest(server.requests().back(), false);
    }

    struct ErrorCase {
        int status;
        std::string_view reason;
        std::string_view code;
        ClientApiError expected;
    };
    for (const auto& failure : std::array<ErrorCase, 3>{
            ErrorCase{503, "Service Unavailable", "subscription_unavailable", ClientApiError::ServerUnavailable},
            ErrorCase{401, "Unauthorized", "replay_rejected", ClientApiError::ReplayRejected},
            ErrorCase{429, "Too Many Requests", "rate_limited", ClientApiError::RateLimited}}) {
        server.enqueue(jsonResponse(failure.status, std::string(failure.reason),
            problemJson(failure.status, failure.code), "application/problem+json"));
        const auto before = server.requests().size();
        const auto result = client.fetchSignedResource(context, ClientSignedResource::Subscription,
            DeviceId, token, proof(), {});
        expect(result.error == failure.expected && !result.value && server.requests().size() == before + 1U,
            "subscription API error became unavailable or triggered fallback");
        expectSubscriptionRequest(server.requests().back(), true);
    }

    // A matching ETag is transport integrity, not schema/signature trust.
    // The signed core must reject this legacy shape rather than adopt it.
    const auto legacyTag = metadataTag(legacy);
    server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", legacyTag}},
        .body = QByteArray::fromStdString(legacy.dump())});
    const auto raw = client.fetchSignedResource(context, ClientSignedResource::Subscription,
        DeviceId, token, proof(), {});
    expect(raw.succeeded() && raw.value->available && raw.value->document == legacy.dump(),
        "subscription transport silently parsed or changed a raw envelope");
    expectSubscriptionRequest(server.requests().back(), true);
}

void signedSubscriptionConditionalResponsesBindTheRequestedEtag()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const auto metadata = Json::parse(w1FixtureBytes(QStringLiteral("subscription-golden-meta.json")).toStdString());
    const auto tag = metadata.at("expected_etag").get<std::string>();
    const auto fetch = [&](const std::string_view requestedTag) {
        return client.fetchSignedResource(context, ClientSignedResource::Subscription,
            DeviceId, token, proof(), requestedTag);
    };
    for (const bool contentLength : {true, false}) {
        server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}},
            .addContentLength = contentLength});
        const auto unchanged = fetch(tag);
        expect(unchanged.succeeded() && unchanged.value->available &&
            unchanged.value->status == ProfileFetchStatus::NotModified && unchanged.value->etag == tag &&
            unchanged.value->document.empty(), "bound subscription 304 failed");
        expectSubscriptionRequest(server.requests().back(), true, tag);
    }
    auto uppercaseTag = tag;
    std::ranges::transform(uppercaseTag, uppercaseTag.begin(), [](const unsigned char character) {
        return static_cast<char>(std::toupper(character));
    });
    for (const auto& headers : std::vector<std::vector<std::pair<std::string, std::string>>>{
            {}, {{"ETag", "\"" + std::string(64U, '0') + "\""}}, {{"ETag", "W/" + tag}},
            {{"ETag", uppercaseTag}}, {{"ETag", tag}, {"ETag", tag}}}) {
        server.enqueue({.status = 304, .reason = "Not Modified", .headers = headers});
        expect(fetch(tag).error == ClientApiError::InvalidResponse, "unbound subscription 304 accepted");
        expectSubscriptionRequest(server.requests().back(), true, tag);
    }
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}}});
    expect(fetch({}).error == ClientApiError::InvalidResponse, "unsolicited subscription 304 accepted");
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}}, .body = "{}"});
    expect(fetch(tag).error == ClientApiError::InvalidResponse, "subscription 304 body declaration accepted");
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}, {"Content-Length", "1"}},
        .addContentLength = false});
    expect(fetch(tag).error == ClientApiError::InvalidResponse, "nonzero subscription 304 declared length accepted");
    const auto beforeInvalidRequest = server.requests().size();
    for (const auto& invalidTag : std::array<std::string, 3>{"W/" + tag, uppercaseTag, "\"opaque\""}) {
        expect(fetch(invalidTag).error == ClientApiError::InvalidRequest,
            "noncanonical subscription conditional request accepted");
    }
    expect(server.requests().size() == beforeInvalidRequest, "invalid subscription ETag sent credentials");
}

void legacySubscriptionTrafficAndExactParserRemainCompatible()
{
    LoopbackHttpServer server;
    auto client = makeClient(server);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const auto original = legacySubscriptionDocument();
    const auto fetch = [&] { return client.fetchSubscription(context, DeviceId, token, proof()); };
    std::vector<Json> valid{original};
    auto unlimited = original;
    unlimited["auto_renew"] = false;
    unlimited["traffic"] = {{"used_bytes", 0U}, {"limit_bytes", nullptr}, {"device_used_bytes", 0U}};
    valid.push_back(std::move(unlimited));
    auto exhausted = original;
    exhausted["traffic"] = {{"used_bytes", 9007199254740991ULL}, {"limit_bytes", 1U},
        {"device_used_bytes", 9007199254740990ULL}};
    valid.push_back(std::move(exhausted));
    for (const auto& document : valid) {
        server.enqueue(jsonResponse(200, "OK", document.dump()));
        const auto result = fetch();
        expect(result.succeeded() && result.value->available && result.value->title == "Учебный тариф" &&
            result.value->expiresAtUnixSeconds == 1791720000LL &&
            result.value->autoRenew == document.at("auto_renew").get<bool>() &&
            result.value->usedBytes == document.at("traffic").at("used_bytes").get<std::uint64_t>() &&
            result.value->deviceUsedBytes == document.at("traffic").at("device_used_bytes").get<std::uint64_t>(),
            "legacy subscription lost title, expiry or independent plan/device traffic");
        const auto& limit = document.at("traffic").at("limit_bytes");
        expect(limit.is_null() ? !result.value->limitBytes :
            result.value->limitBytes == limit.get<std::uint64_t>(), "legacy limited/unlimited quota changed");
        expect(result.value->titles == std::vector<std::pair<std::string, std::string>>{
            {"de", "Testtarif"}, {"en", "Fixture plan"}, {"fr", "Forfait exemple"},
            {"ru", "Учебный тариф"}, {"zh", "测试套餐"}}, "legacy Unicode localized titles changed");
        expectSubscriptionRequest(server.requests().back(), false);
    }

    const auto rejectDocument = [&](const Json& document, const std::string_view description) {
        server.enqueue(jsonResponse(200, "OK", document.dump()));
        expect(fetch().error == ClientApiError::InvalidResponse,
            "legacy subscription accepted " + std::string(description));
    };
    rejectDocument(Json::parse(w1FixtureBytes(QStringLiteral("subscription-golden.json")).toStdString()),
        "signed schema-2 envelope");
    const auto rejectMutation = [&](const std::string& pointer, const Json& value) {
        auto document = original;
        document[Json::json_pointer(pointer)] = value;
        rejectDocument(document, pointer);
    };
    for (const auto& invalidSchema : std::array<Json, 4>{Json(true), Json(1.0), Json(2U), Json(nullptr)}) {
        rejectMutation("/schema", invalidSchema);
    }
    for (const auto pointer : {"/extra", "/plan/extra", "/traffic/extra"}) {
        auto document = original; document[Json::json_pointer(pointer)] = "future-metadata";
        server.enqueue(jsonResponse(200, "OK", document.dump()));
        expect(fetch().succeeded(), "additive subscription metadata rejected");
    }
    auto missing = original;
    missing.erase("as_of");
    rejectDocument(missing, "missing as_of");
    for (const char* const field : {"used_bytes", "limit_bytes", "device_used_bytes"}) {
        for (const auto& invalidCounter : std::array<Json, 5>{Json(true), Json(-1), Json(1.5),
                Json(9007199254740992ULL), Json("1")}) {
            rejectMutation(std::string("/traffic/") + field, invalidCounter);
        }
    }
    rejectMutation("/traffic/limit_bytes", 0U);
    rejectMutation("/traffic/used_bytes", nullptr);
    rejectMutation("/traffic/device_used_bytes", nullptr);
    rejectMutation("/auto_renew", 1U);
    rejectMutation("/expires_at", "2026-13-11T12:00:00Z");
    rejectMutation("/as_of", "2026-10-08T12:00:00");
    rejectMutation("/plan/title", "");
    rejectMutation("/plan/title", std::string(65U, 'a'));
    rejectMutation("/plan/title", "bad\nname");
    rejectMutation("/plan/titles", Json::object());
    rejectMutation("/plan/titles", Json{{"RU", "name"}});
    rejectMutation("/plan/titles", Json{{"english", "name"}});
    rejectMutation("/plan/titles", Json{{"ru", false}});

    auto duplicateWire = original.dump();
    duplicateWire.insert(1U, "\"schema\":1,");
    server.enqueue(jsonResponse(200, "OK", duplicateWire));
    expect(fetch().error == ClientApiError::InvalidResponse, "legacy duplicate JSON keys accepted");
    auto invalidUtf8 = original.dump();
    const auto titleOffset = invalidUtf8.find("Учебный тариф");
    expect(titleOffset != std::string::npos, "legacy title fixture lacks UTF-8 title");
    invalidUtf8[titleOffset] = static_cast<char>(0xffU);
    server.enqueue(jsonResponse(200, "OK", invalidUtf8));
    expect(fetch().error == ClientApiError::InvalidResponse, "legacy invalid UTF-8 title accepted");
    for (const bool contentLength : {true, false}) {
        auto boundaryWire = original.dump();
        expect(boundaryWire.size() < 4096U, "legacy fixture exceeds parser boundary");
        boundaryWire.resize(4096U, ' ');
        server.enqueue({.headers = {{"Content-Type", "application/json"}},
            .body = QByteArray::fromStdString(boundaryWire), .addContentLength = contentLength});
        expect(fetch().succeeded(), "legacy exact 4096-byte parser boundary rejected");
        boundaryWire.push_back(' ');
        server.enqueue({.headers = {{"Content-Type", "application/json"}},
            .body = QByteArray::fromStdString(boundaryWire), .addContentLength = contentLength});
        expect(fetch().error == ClientApiError::InvalidResponse, "legacy 4097-byte body accepted");
    }
    server.enqueue(jsonResponse(200, "OK", original.dump(), "text/plain"));
    expect(fetch().error == ClientApiError::InvalidResponse, "legacy wrong content type accepted");
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", metadataTag(original)}}});
    expect(fetch().error == ClientApiError::InvalidResponse, "legacy accepted signed-cache 304");
    expectSubscriptionRequest(server.requests().back(), false);
    for (const bool problemDocument : {false, true}) {
        server.enqueue(problemDocument
            ? jsonResponse(404, "Not Found", problemJson(404, "subscription_unavailable"), "application/problem+json")
            : ResponseSpec{.status = 404, .reason = "Not Found", .body = "legacy capability missing"});
        const auto unavailable = fetch();
        expect(unavailable.succeeded() && !unavailable.value->available, "legacy optional 404 became an error");
        expectSubscriptionRequest(server.requests().back(), false);
    }
}

void optionalExitPingHostUsesCurrentVersion()
{
    LoopbackHttpServer server;
    QtNetworkClientApi client({
        .baseUrl = server.baseUrl(), .appVersion = "0.6.3", .allowInsecureLoopbackForTests = true,
    });
    const auto token = bytes(AccessToken);
    const ClientRequestContext read{.requestId = std::string(RequestId)};
    auto exits = Json::parse(R"({"schema":3,"current":"ams","choose_entry":true,"choose_exit":true,
        "options":[{"code":"ams","region":"nl","label":"Amsterdam","entries":["enx1"],"locked":false}]})");
    server.enqueue(jsonResponse(200, "OK", exits.dump()));
    const auto legacy = client.fetchExits(read, DeviceId, token, proof());
    expect(legacy.succeeded() && legacy.value->options.front().pingHost.empty(),
        "legacy exits acquired a fabricated ping target");

    exits["options"][0]["ping_host"] = "exit.example.test";
    for (const bool select : {false, true}) {
        server.enqueue(jsonResponse(200, "OK", exits.dump()));
        const auto result = select ? client.selectExit(mutationContext(), DeviceId, token, proof(), "ams")
            : client.fetchExits(read, DeviceId, token, proof());
        expect(result.succeeded() && result.value->options.front().pingHost == "exit.example.test",
            "operator ping target was dropped");
        expect(server.requests().back().headers.at("x-devour-client-version") == "0.6.3",
            "directory metadata version header is missing");
    }

    for (const auto& invalid : std::vector<Json>{nullptr, false, "", "exit.example.test:443",
             "https://exit.example.test", "[2001:db8::1]", std::string(254U, 'a')}) {
        exits["options"][0]["ping_host"] = invalid;
        server.enqueue(jsonResponse(200, "OK", exits.dump()));
        expect(client.fetchExits(read, DeviceId, token, proof()).error == ClientApiError::InvalidResponse,
            "malformed exit ping target was accepted");
    }

    std::string localizedText;
    for (int i = 0; i < 48; ++i) localizedText += "\xf0\x9f\x8c\x8f";
    const Json description = {{"en", localizedText}, {"ru", localizedText}, {"de", localizedText},
        {"fr", localizedText}, {"hi", localizedText}, {"zh", localizedText}, {"es", localizedText},
        {"ja", localizedText}};
    auto options = Json::array();
    for (int index = 0; index < 16; ++index) {
        auto option = exits.at("options").at(0);
        option["code"] = "exit" + std::to_string(index);
        option["description"] = description;
        option["ping_host"] = "exit.example.test";
        options.push_back(std::move(option));
    }
    exits["current"] = "exit0";
    exits["options"] = std::move(options);
    const auto fullCatalog = exits.dump();
    expect(fullCatalog.size() > 16U * 1024U, "large exit catalog did not exceed the old response bound");
    server.enqueue(jsonResponse(200, "OK", fullCatalog));
    const auto full = client.fetchExits(read, DeviceId, token, proof());
    expect(full.succeeded() && full.value->options.size() == 16U,
        "large provider exit catalog with descriptions and ping targets was rejected");
}

void exactExitProtocolsRequireSchemaFour()
{
    LoopbackHttpServer server;
    QtNetworkClientApi client({
        .baseUrl = server.baseUrl(), .appVersion = "0.7.2", .allowInsecureLoopbackForTests = true,
    });
    const auto token = bytes(AccessToken);
    const ClientRequestContext read{.requestId = std::string(RequestId)};
    const auto fetch = [&](const Json& body) {
        server.enqueue(jsonResponse(200, "OK", body.dump()));
        return client.fetchExits(read, DeviceId, token, proof());
    };
    auto exits = Json::parse(R"({"schema":4,"current":"ams","choose_entry":true,"choose_exit":true,
        "options":[{"code":"ams","region":"nl","label":"Amsterdam","entries":["enx1"],"locked":false,
                    "exact_protocols":["hysteria2"]},
                   {"code":"fra","region":"de","label":"Frankfurt","entries":["enx1"],"locked":true,
                    "exact_protocols":[]}]})");
    const auto accepted = fetch(exits);
    expect(accepted.succeeded() && accepted.value->options[0].exactProtocols == std::vector<std::string>{"hysteria2"} &&
        accepted.value->options[1].exactProtocols.empty() && accepted.value->options[1].locked,
        "schema 4 exits were rejected or lost their exact protocols");
    for (const auto& invalid : std::vector<Json>{nullptr, "hysteria2", Json::array({"hysteria2", "hysteria2"}),
             Json::array({"Hysteria2"}), Json::array({1}), Json::array({"a1","a2","a3","a4","a5","a6","a7","a8","a9"})}) {
        auto malformed = exits;
        malformed["options"][0]["exact_protocols"] = invalid;
        expect(fetch(malformed).error == ClientApiError::InvalidResponse, "malformed exact protocols were accepted");
    }
    auto missing = exits;
    missing["options"][0].erase("exact_protocols");
    expect(fetch(missing).error == ClientApiError::InvalidResponse, "schema 4 without exact protocols was accepted");
    auto older = exits;
    older["schema"] = 3;
    expect(fetch(older).error == ClientApiError::InvalidResponse, "schema 3 accepted a schema 4 field");
    auto newer = exits;
    newer["schema"] = 5;
    expect(fetch(newer).error == ClientApiError::InvalidResponse, "an unknown exits schema was accepted");
}

void exitLabelsCountUnicodeCodePoints()
{
    LoopbackHttpServer server;
    QtNetworkClientApi client({
        .baseUrl = server.baseUrl(), .appVersion = "0.6.7", .allowInsecureLoopbackForTests = true,
    });
    const auto token = bytes(AccessToken);
    const ClientRequestContext read{.requestId = std::string(RequestId)};
    auto exits = Json::parse(R"({"schema":3,"current":"ams","choose_entry":true,"choose_exit":true,
        "options":[{"code":"ams","region":"nl","label":"Amsterdam","entries":["enx1"],"locked":false}]})");
    const std::string globe = "\xf0\x9f\x8c\x8f";
    for (const bool select : {false, true}) {
        for (const auto letters : {62U, 63U, 64U}) {
            const auto label = std::string(letters, 'a') + globe;
            exits["options"][0]["label"] = label;
            server.enqueue(jsonResponse(200, "OK", exits.dump(-1, ' ', select)));
            const auto result = select ? client.selectExit(mutationContext(), DeviceId, token, proof(), "ams")
                : client.fetchExits(read, DeviceId, token, proof());
            if (letters < 64U) {
                expect(result.succeeded() && result.value->options.front().label == label,
                    "valid exit label with a supplementary character was rejected or changed");
            } else {
                expect(result.error == ClientApiError::InvalidResponse, "65-code-point exit label was accepted");
            }
        }
    }
}

void exitPingMustComeFromAnEligibleEntry()
{
    LoopbackHttpServer server;
    QtNetworkClientApi client({
        .baseUrl = server.baseUrl(), .appVersion = "0.6.6", .allowInsecureLoopbackForTests = true,
    });
    const auto token = bytes(AccessToken);
    const ClientRequestContext read{.requestId = std::string(RequestId)};
    auto exits = Json::parse(R"({"schema":3,"current":"ams","choose_entry":true,"choose_exit":true,
        "options":[{"code":"ams","region":"nl","label":"Amsterdam","entries":["enx1","enx2"],"locked":false,
        "entry_pings":[{"entry":"enx1","rtt_ms":42},{"entry":"enx2","rtt_ms":37}]}]})");
    for (const bool select : {false, true}) {
        server.enqueue(jsonResponse(200, "OK", exits.dump()));
        const auto result = select ? client.selectExit(mutationContext(), DeviceId, token, proof(), "ams")
            : client.fetchExits(read, DeviceId, token, proof());
        expect(result.succeeded() && result.value->options.front().entryPings.size() == 2U,
            "provider entry-to-exit measurements were dropped");
        const auto& ping = result.value->options.front().entryPings.front();
        expect(ping.entry == "enx1" && ping.milliseconds == 42 &&
            server.requests().back().headers.at("x-devour-client-version") == "0.6.6",
            "entry-to-exit measurement or version header changed");
    }

    for (const auto& invalid : std::vector<Json>{nullptr, {{"entry", "enx1"}},
             {{"entry", "other"}, {"rtt_ms", 42}}, {{"entry", "enx1"}, {"rtt_ms", -1}},
             {{"entry", "enx1"}, {"rtt_ms", 1.5}}, {{"entry", "enx1"}, {"rtt_ms", 5001}}}) {
        exits["options"][0]["entry_pings"] = Json::array({invalid});
        server.enqueue(jsonResponse(200, "OK", exits.dump()));
        expect(client.fetchExits(read, DeviceId, token, proof()).error == ClientApiError::InvalidResponse,
            "invalid entry-to-exit measurement was accepted");
    }
    const Json duplicate = {{"entry", "enx1"}, {"rtt_ms", 42}};
    exits["options"][0]["entry_pings"] = Json::array({duplicate, duplicate});
    server.enqueue(jsonResponse(200, "OK", exits.dump()));
    expect(client.fetchExits(read, DeviceId, token, proof()).error == ClientApiError::InvalidResponse,
        "duplicate entry-to-exit measurements were accepted");

    std::string localizedText;
    for (int index = 0; index < 48; ++index) localizedText += "\xf0\x9f\x8c\x8f";
    const auto fullLabel = localizedText + localizedText.substr(0U, 16U * 4U);
    auto description = Json::object();
    for (const auto* language : {"en", "ru", "de", "fr", "hi", "zh", "es", "ja"}) {
        description[language] = localizedText;
    }
    auto entries = Json::array();
    auto pings = Json::array();
    auto options = Json::array();
    for (int index = 10; index < 26; ++index) {
        const auto entry = "entry_00000000" + std::to_string(index);
        entries.push_back(entry);
        pings.push_back({{"entry", entry}, {"rtt_ms", 5000 - index}});
    }
    for (int index = 10; index < 26; ++index) {
        options.push_back({{"code", "exit_000000000" + std::to_string(index)}, {"region", "nl"},
            {"label", fullLabel}, {"entries", entries}, {"locked", false},
            {"description", description}, {"entry_pings", pings}});
    }
    exits["current"] = options.front().at("code");
    exits["options"] = options;
    for (const bool escapeUnicode : {false, true}) {
        const auto catalog = exits.dump(-1, ' ', escapeUnicode);
        expect(catalog.size() > 40U * 1024U, "full exit catalog did not exceed the old response bound");
        server.enqueue(jsonResponse(200, "OK", catalog));
        const auto full = client.fetchExits(read, DeviceId, token, proof());
        expect(full.succeeded() && full.value->options.size() == options.size(),
            "full exit catalog with descriptions and entry-to-exit measurements was rejected");
        for (const auto& option : full.value->options) {
            expect(option.label == fullLabel && option.description.at("ja") == localizedText &&
                option.entryPings.size() == pings.size(),
                "full exit catalog lost labels, descriptions or entry-to-exit measurements");
            for (std::size_t index = 0; index < option.entryPings.size(); ++index) {
                const auto& sample = option.entryPings[index];
                expect(sample.entry == pings[index].at("entry").get_ref<const std::string&>() &&
                        sample.milliseconds == pings[index].at("rtt_ms").get<int>(),
                    "full exit catalog changed an entry-to-exit measurement");
            }
        }
    }
}

void serverDescriptionsUseCurrentVersionAndCanonicalLocationsEtag()
{
    LoopbackHttpServer server;
    QtNetworkClientApi client({
        .baseUrl = server.baseUrl(), .appVersion = "0.5.26", .allowInsecureLoopbackForTests = true,
    });
    const auto token = bytes(AccessToken);
    const ClientRequestContext read{.requestId = std::string(RequestId)};
    const auto checkRequest = [&](const std::string_view method, const std::string_view path) {
        const auto& request = server.requests().back();
        expect(request.method == method && request.target == path &&
            request.headers.at("x-devour-client-version") == "0.5.26", "description version header is missing");
    };

    server.enqueue({.status = 304, .reason = "Not Modified"});
    expect(client.fetchProfile(read, DeviceId, token, proof(), "\"profile\"").succeeded(),
        "profile transport fixture failed");
    checkRequest("GET", "/v1/profile");

    auto exits = Json::parse(R"({"schema":3,"current":"ams","choose_entry":true,"choose_exit":true,
        "options":[{"code":"ams","region":"nl","label":"Amsterdam","entries":["enx1"],"locked":false}]})");
    server.enqueue(jsonResponse(200, "OK", exits.dump()));
    const auto legacy = client.fetchExits(read, DeviceId, token, proof());
    expect(legacy.succeeded() && legacy.value->options.front().description.empty(), "legacy exits changed");
    checkRequest("GET", "/v1/exits");

    const auto vector = Json::parse(w1FixtureBytes("server-description-locations-vector.json").toStdString());
    const auto description = vector.at("input").at("locations").at(0).at("description");
    exits["options"][0]["description"] = description;
    for (const bool select : {false, true}) {
        server.enqueue(jsonResponse(200, "OK", exits.dump(2, ' ', true)));
        const auto result = select ? client.selectExit(mutationContext(), DeviceId, token, proof(), "ams")
            : client.fetchExits(read, DeviceId, token, proof());
        expect(result.succeeded() && result.value->options.front().description.size() == description.size() &&
            result.value->options.front().description.at("ja") == description.at("ja").get<std::string>(),
            "exit description or unknown language was discarded");
        checkRequest(select ? "POST" : "GET", "/v1/exits");
    }
    for (const Json& invalid : std::vector<Json>{
            1, {{"ru", "text"}}, {{"en", std::string(49U, 'x')}},
            {{"en", "a\xc2\x80"}}, {{"en", "a\xc2\x9b"}}, {{"en", "a\xc2\x9f"}}}) {
        exits["options"][0]["description"] = invalid;
        server.enqueue(jsonResponse(200, "OK", exits.dump()));
        expect(client.fetchExits(read, DeviceId, token, proof()).error == ClientApiError::InvalidResponse,
            "malformed exit description was accepted");
    }

    const auto wire = vector.at("input").dump(2, ' ', true);
    const auto tag = "\"" + vector.at("signed_sha256").get<std::string>() + "\"";
    const auto fetch = [&](const std::string_view etag = {}) {
        return client.fetchSignedResource(read, ClientSignedResource::Locations, DeviceId, token, proof(), etag);
    };
    server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", tag}},
        .body = QByteArray::fromStdString(wire)});
    const auto locations = fetch();
    expect(locations.succeeded() && locations.value->document == wire && locations.value->etag == tag,
        "locations ETag did not match the bot's full canonical UTF-8 bytes");
    checkRequest("GET", "/v1/locations");
    expect(server.requests().back().headers.at("x-rb-locations-capabilities") == "locations-v1",
        "locations capability opt-in missing");

    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}}});
    const auto cached = fetch(tag);
    expect(cached.succeeded() && cached.value->status == ProfileFetchStatus::NotModified &&
        server.requests().back().headers.at("if-none-match") == tag,
        "description-bearing locations conditional read did not preserve the ETag");
    server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", metadataTag(vector.at("input"))}},
        .body = QByteArray::fromStdString(wire)});
    expect(fetch().error == ClientApiError::InvalidResponse, "locations accepted a non-UTF-8 canonical ETag");
}

void signedMetadataUsesBoundedAuthenticatedResources()
{
    LoopbackHttpServer server;
    auto client = makeClient(server, std::chrono::seconds(2), 128U * 1024U);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const Json document{{"schema", 1}, {"text", "Привет"}, {"unverified", true}};
    const auto tag = metadataTag(document);
    const auto wire = document.dump(2); // ETag is canonical, not wire whitespace.
    for (const auto resource : {ClientSignedResource::ClientConfig, ClientSignedResource::Notices,
            ClientSignedResource::Status, ClientSignedResource::Devices, ClientSignedResource::Subscription}) {
        server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", tag},
            {"X-RB-Config-Version", "999999"}}, .body = QByteArray::fromStdString(wire)});
        const auto received = client.fetchSignedResource(context, resource, DeviceId, token, proof(), {}, "zh");
        expect(received.succeeded() && received.value->available &&
            received.value->status == ProfileFetchStatus::Modified &&
            received.value->document == wire && received.value->etag == tag,
            "signed metadata transport altered or accepted invalid bytes");
        const auto& request = server.requests().back();
        const auto expectedPath = std::string(devour::client::clientSignedResourcePath(resource)) +
            (resource == ClientSignedResource::Notices ? "?locale=zh" : "");
        expect(request.method == "GET" && request.target == expectedPath && request.body.isEmpty() &&
            request.headers.at("authorization") == "DPoP " + std::string(AccessToken) &&
            request.headers.at("dpop") == proof(), "metadata DPoP wire shape mismatch");
        expect(request.headers.contains("x-rb-subscription-schema") ==
            (resource == ClientSignedResource::Subscription), "schema negotiation on wrong resource");
        if (resource == ClientSignedResource::Subscription) {
            expect(request.headers.at("x-rb-subscription-schema") == "2", "signed subscription schema not requested");
        }
    }
    for (const auto locale : {"ru", "en", "zh", "fr", "de"}) {
        server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}}});
        const auto result = client.fetchSignedResource(context, ClientSignedResource::Notices,
            DeviceId, token, proof(), tag, locale);
        expect(result.succeeded() && result.value->available &&
            result.value->status == ProfileFetchStatus::NotModified && result.value->document.empty(),
            "valid metadata conditional read failed");
        expect(server.requests().back().target == std::string("/v1/notices?locale=") + locale &&
            server.requests().back().headers.at("if-none-match") == tag,
            "metadata conditional locale query mismatch");
    }
    const auto requestCount = server.requests().size();
    for (const auto locale : {"RU", "en&locale=ru", "%72u", "es", "", "ru?other=x"}) {
        expect(client.fetchSignedResource(context, ClientSignedResource::Notices, DeviceId,
            token, proof(), tag, locale).error == ClientApiError::InvalidRequest, "unsafe locale accepted");
    }
    for (const auto& invalidTag : std::array<std::string, 3>{
            "W/" + tag, "\"opaque\"", "\"" + std::string(64, 'A') + "\""}) {
        expect(client.fetchSignedResource(context, ClientSignedResource::ClientConfig, DeviceId,
            token, proof(), invalidTag).error == ClientApiError::InvalidRequest, "unsafe conditional tag accepted");
    }
    expect(client.fetchSignedResource(context, static_cast<ClientSignedResource>(999), DeviceId,
        token, proof(), tag).error == ClientApiError::InvalidRequest && server.requests().size() == requestCount,
        "metadata validation made a network request");

    const auto fetch = [&](const std::string_view requestedTag = {}) {
        return client.fetchSignedResource(context, ClientSignedResource::ClientConfig,
            DeviceId, token, proof(), requestedTag);
    };
    for (const auto& headers : std::vector<std::vector<std::pair<std::string, std::string>>>{
            {}, {{"ETag", "\"" + std::string(64, '0') + "\""}}, {{"ETag", "W/" + tag}},
            {{"ETag", tag}, {"ETag", tag}}}) {
        server.enqueue({.status = 304, .reason = "Not Modified", .headers = headers});
        expect(fetch(tag).error == ClientApiError::InvalidResponse, "unbound 304 accepted");
    }
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}}});
    expect(fetch().error == ClientApiError::InvalidResponse, "unsolicited 304 accepted");
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", tag}}, .body = "{}"});
    expect(fetch(tag).error == ClientApiError::InvalidResponse, "304 body declaration accepted");
    server.enqueue({.status = 200, .headers = {{"Content-Type", "application/json"},
        {"ETag", "\"" + std::string(64, '0') + "\""}}, .body = QByteArray::fromStdString(wire)});
    expect(fetch().error == ClientApiError::InvalidResponse, "forged canonical ETag accepted");
    server.enqueue({.status = 200, .headers = {{"Content-Type", "application/json"}, {"ETag", tag}},
        .body = "{\"schema\":1,\"schema\":1}"});
    expect(fetch().error == ClientApiError::InvalidResponse, "duplicate metadata fields accepted");
    server.enqueue({.status = 200, .headers = {{"Content-Type", "application/json"}, {"ETag", tag}},
        .body = QByteArray(65537, ' ')});
    expect(fetch().error == ClientApiError::InvalidResponse, "metadata size limit ignored");
    server.enqueue({.status = 404, .reason = "Not Found", .body = "optional endpoint missing"});
    const auto missing = fetch();
    expect(missing.succeeded() && !missing.value->available, "optional metadata 404 became an error");
}

[[nodiscard]] Json transportMetadataOfSize(const std::size_t size)
{
    // This verifies the transport's byte/ETag contract only. The synthetic
    // JSON carries no trusted signature and must never be accepted as policy.
    Json document{{"schema", 1}, {"transport_only", true}, {"padding", ""}};
    const auto overhead = document.dump().size();
    expect(size >= overhead, "transport metadata size is smaller than JSON framing");
    document["padding"] = std::string(size - overhead, 'a');
    expect(document.dump().size() == size, "transport metadata boundary fixture drifted");
    return document;
}

void signedMetadataResponseLimitsAreResourceSpecific()
{
    LoopbackHttpServer server;
    auto client = makeClient(server, std::chrono::seconds(3), 1024U * 1024U);
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    constexpr std::size_t ordinaryLimit = 64U * 1024U;
    constexpr std::size_t devicesLimit = 256U * 1024U;
    constexpr std::size_t noticesLimit = 768U * 1024U;
    const auto fetch = [&](const ClientSignedResource resource, const std::string_view etag = {}) {
        return client.fetchSignedResource(context, resource, DeviceId, token, proof(), etag, "ru");
    };
    const auto enqueue = [&](const Json& document, const bool contentLength) {
        server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", metadataTag(document)}},
            .body = QByteArray::fromStdString(document.dump()), .addContentLength = contentLength});
    };

    // The former common ceiling must be lifted for notices alone, including
    // EOF-framed streaming responses that declare no Content-Length.
    const auto expanded = transportMetadataOfSize(ordinaryLimit + 1U);
    for (const bool contentLength : {true, false}) {
        enqueue(expanded, contentLength);
        const auto received = fetch(ClientSignedResource::Notices);
        expect(received.succeeded() && received.value->available &&
            received.value->status == ProfileFetchStatus::Modified &&
            received.value->document == expanded.dump() && received.value->etag == metadataTag(expanded),
            "notice above 64 KiB was rejected or altered");
        const auto& request = server.requests().back();
        expect(request.target == "/v1/notices?locale=ru" && request.body.isEmpty() &&
            request.headers.at("authorization") == "DPoP " + std::string(AccessToken) &&
            request.headers.at("dpop") == proof(), "large notice request lost authenticated wire contract");
    }

    for (const auto resource : {ClientSignedResource::Notices, ClientSignedResource::ClientConfig,
            ClientSignedResource::Status, ClientSignedResource::Subscription, ClientSignedResource::Devices}) {
        const auto limit = resource == ClientSignedResource::Notices ? noticesLimit
            : resource == ClientSignedResource::Devices ? devicesLimit
            : ordinaryLimit;
        const auto exact = transportMetadataOfSize(limit);
        const auto excess = transportMetadataOfSize(limit + 1U);
        for (const bool contentLength : {true, false}) {
            enqueue(exact, contentLength);
            const auto received = fetch(resource);
            expect(received.succeeded() && received.value->available && received.value->document == exact.dump() &&
                received.value->etag == metadataTag(exact), "resource rejected its exact response-size ceiling");
            enqueue(excess, contentLength);
            expect(fetch(resource).error == ClientApiError::InvalidResponse,
                "resource accepted excess declared or streamed response bytes");
        }
        // A forged excessive declaration must fail before accepting a small,
        // otherwise valid body; this separately exercises header bounds.
        const Json smallDocument{{"schema", 1}, {"transport_only", true}};
        server.enqueue({.headers = {{"Content-Type", "application/json"}, {"ETag", metadataTag(smallDocument)},
            {"Content-Length", std::to_string(limit + 1U)}},
            .body = QByteArray::fromStdString(smallDocument.dump()), .addContentLength = false});
        expect(fetch(resource).error == ClientApiError::InvalidResponse,
            "resource accepted excessive Content-Length declaration");
    }

    const auto large = transportMetadataOfSize(noticesLimit);
    const auto largeTag = metadataTag(large);
    server.enqueue({.headers = {{"Content-Type", "application/json"},
        {"ETag", "\"" + std::string(64U, '0') + "\""}}, .body = QByteArray::fromStdString(large.dump())});
    expect(fetch(ClientSignedResource::Notices).error == ClientApiError::InvalidResponse,
        "expanded notice response bypassed canonical full-document ETag validation");
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", largeTag}}});
    const auto cached = fetch(ClientSignedResource::Notices, largeTag);
    expect(cached.succeeded() && cached.value->status == ProfileFetchStatus::NotModified &&
        cached.value->etag == largeTag && cached.value->document.empty(),
        "expanded notice response broke bound conditional read");
    server.enqueue({.status = 304, .reason = "Not Modified", .headers = {{"ETag", largeTag}}, .body = "{}"});
    expect(fetch(ClientSignedResource::Notices, largeTag).error == ClientApiError::InvalidResponse,
        "expanded notice conditional read accepted body-bearing 304");

    // A narrower caller maximum remains effective even for notices.
    auto narrowClient = makeClient(server, std::chrono::seconds(3), 128U * 1024U);
    const auto aboveCallerLimit = transportMetadataOfSize(128U * 1024U + 1U);
    for (const bool contentLength : {true, false}) {
        enqueue(aboveCallerLimit, contentLength);
        expect(narrowClient.fetchSignedResource(context, ClientSignedResource::Notices,
            DeviceId, token, proof(), {}).error == ClientApiError::InvalidResponse,
            "notice capability bypassed caller maximum response bound");
    }
}

class EphemeralTlsIdentity final {
public:
    EphemeralTlsIdentity()
    {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
            EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
        expect(context && EVP_PKEY_keygen_init(context.get()) == 1 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), 2048) == 1, "ephemeral TLS key setup failed");
        EVP_PKEY* created = nullptr;
        expect(EVP_PKEY_keygen(context.get(), &created) == 1, "ephemeral TLS key generation failed");
        key_.reset(created);
        std::unique_ptr<BIO, decltype(&BIO_free)> buffer(BIO_new(BIO_s_mem()), BIO_free);
        expect(buffer && PEM_write_bio_PrivateKey(buffer.get(), key_.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "ephemeral TLS key encoding failed");
        char* memory = nullptr;
        const long length = BIO_get_mem_data(buffer.get(), &memory);
        privateKey_ = QSslKey(QByteArray(memory, static_cast<qsizetype>(length)), QSsl::Rsa);
        expect(!privateKey_.isNull(), "Qt rejected ephemeral TLS key");
    }

    [[nodiscard]] QSslCertificate certificate(const bool expired = false)
    {
        std::unique_ptr<X509, decltype(&X509_free)> certificate(X509_new(), X509_free);
        expect(certificate && X509_set_version(certificate.get(), 2) == 1 &&
            ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), ++serial_) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -3600) &&
            X509_gmtime_adj(X509_getm_notAfter(certificate.get()), expired ? -60 : 86400) &&
            X509_set_pubkey(certificate.get(), key_.get()) == 1, "ephemeral TLS certificate setup failed");
        auto* name = X509_get_subject_name(certificate.get());
        expect(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0) == 1 &&
            X509_set_issuer_name(certificate.get(), name) == 1 &&
            X509_sign(certificate.get(), key_.get(), EVP_sha256()) > 0, "ephemeral TLS certificate signing failed");
        const int length = i2d_X509(certificate.get(), nullptr);
        QByteArray encoded(length, '\0');
        auto* cursor = reinterpret_cast<unsigned char*>(encoded.data());
        expect(i2d_X509(certificate.get(), &cursor) == length, "ephemeral certificate DER encoding failed");
        const auto certificates = QSslCertificate::fromData(encoded, QSsl::Der);
        expect(certificates.size() == 1, "Qt rejected ephemeral certificate");
        return certificates.front();
    }

    [[nodiscard]] const QSslKey& privateKey() const noexcept { return privateKey_; }

    [[nodiscard]] std::string pin() const
    {
        const int length = i2d_PUBKEY(key_.get(), nullptr);
        std::vector<unsigned char> spki(static_cast<std::size_t>(length));
        auto* cursor = spki.data();
        expect(i2d_PUBKEY(key_.get(), &cursor) == length, "ephemeral SPKI DER encoding failed");
        return pinOf(QByteArray(reinterpret_cast<const char*>(spki.data()), length));
    }

    [[nodiscard]] std::string rawKeyPin() const
    {
        // i2d_PublicKey on RSA is bare PKCS#1, unlike i2d_PUBKEY's SPKI.
        const int length = i2d_PublicKey(key_.get(), nullptr);
        expect(length > 0, "raw RSA key length failed");
        std::vector<unsigned char> encoded(static_cast<std::size_t>(length));
        auto* cursor = encoded.data();
        expect(i2d_PublicKey(key_.get(), &cursor) == length, "raw RSA key encoding failed");
        return pinOf(QByteArray(reinterpret_cast<const char*>(encoded.data()), length));
    }

    [[nodiscard]] static std::string pinOf(const QByteArray& encoded)
    {
        std::array<unsigned char, 32> digest{};
        unsigned int length = 0;
        expect(EVP_Digest(encoded.constData(), static_cast<std::size_t>(encoded.size()), digest.data(), &length,
            EVP_sha256(), nullptr) == 1 && length == digest.size(), "ephemeral SPKI hash failed");
        return "sha256/" + QByteArray(reinterpret_cast<const char*>(digest.data()),
            static_cast<qsizetype>(digest.size())).toBase64().toStdString();
    }

private:
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key_{nullptr, EVP_PKEY_free};
    QSslKey privateKey_;
    long serial_{1};
};

class LoopbackTlsHttpServer final : public QTcpServer {
public:
    enum class ReplyMode { Normal, Infrastructure503, CloseAfterRequest };
    LoopbackTlsHttpServer(QSslCertificate certificate, QSslKey key)
        : certificate_(std::move(certificate)), key_(std::move(key))
    {
        expect(listen(QHostAddress::LocalHost, 0), "TLS fixture cannot listen");
    }

    [[nodiscard]] std::string baseUrl() const
    {
        return "https://127.0.0.1:" + std::to_string(serverPort());
    }
    [[nodiscard]] std::size_t requestCount() const noexcept { return requestCount_; }
    [[nodiscard]] const std::vector<QByteArray>& capturedRequests() const noexcept { return capturedRequests_; }
    void holdResponses(const bool hold) noexcept { holdResponses_ = hold; }
    void delayResponses(const std::chrono::milliseconds delay) noexcept { responseDelay_ = delay; }
    void acceptConnectProxy() noexcept { acceptConnectProxy_ = true; }
    void replyMode(const ReplyMode mode) noexcept { replyMode_ = mode; }

protected:
    void incomingConnection(const qintptr descriptor) override
    {
        auto* socket = new QSslSocket(this);
        expect(socket->setSocketDescriptor(descriptor), "TLS fixture socket descriptor failed");
        socket->setLocalCertificate(certificate_);
        socket->setPrivateKey(key_);
        socket->setPeerVerifyMode(QSslSocket::VerifyNone);
        socket->setProtocol(QSsl::TlsV1_2OrLater);
        auto buffer = std::make_shared<QByteArray>();
        QObject::connect(socket, &QSslSocket::readyRead, this, [this, socket, buffer] {
            if (!socket->isEncrypted()) return;
            buffer->append(socket->readAll());
            if (!buffer->contains("\r\n\r\n")) return;
            const auto end = buffer->indexOf("\r\n\r\n") + 4;
            qsizetype bodyLength = 0;
            for (const auto& row : buffer->left(end).split('\n')) {
                if (row.toLower().startsWith("content-length:")) bodyLength = row.mid(15).trimmed().toLongLong();
            }
            if (buffer->size() < end + bodyLength) return;
            ++requestCount_;
            capturedRequests_.push_back(*buffer);
            if (holdResponses_) return;
            if (replyMode_ == ReplyMode::CloseAfterRequest) {
                socket->disconnectFromHost();
                return;
            }
            if (replyMode_ == ReplyMode::Infrastructure503) {
                const QByteArray body("<html>temporary upstream outage</html>");
                socket->write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: " +
                    QByteArray::number(body.size()) + "\r\n\r\n" + body);
                socket->disconnectFromHost();
                return;
            }
            const auto headers = buffer->toLower();
            const bool catalog = headers.startsWith("get /v1/catalog ");
            const bool health = headers.startsWith("get /healthz ");
            const bool profile = headers.startsWith("get /v1/profile ");
            expect(catalog || health || (headers.contains("authorization: dpop ") && headers.contains("dpop: ")),
                "TLS fixture request missed authenticated headers");
            if (health) expect(!headers.contains("authorization:") && !headers.contains("dpop:") &&
                !headers.contains("idempotency-key:"), "TLS health probe exposed credentials");
            const bool reconcile = headers.startsWith("post /v1/profile/reconcile ");
            const Json document = reconcile ? Json{{"operation_id", std::string(OperationId)}, {"state", "accepted"}}
                : Json{{"schema", 1}, {"unverified", true}};
            const auto body = QByteArray::fromStdString(document.dump());
            const auto response = QByteArray(reconcile ? "HTTP/1.1 202 Accepted" : "HTTP/1.1 200 OK") + "\r\nConnection: close\r\nContent-Type: " +
                QByteArray(profile ? "application/vnd.devour.profile+json" : "application/json") + "\r\nETag: " +
                QByteArray::fromStdString(metadataTag(document)) + "\r\nContent-Length: " +
                QByteArray::number(body.size()) + "\r\n\r\n" + body;
            QTimer::singleShot(responseDelay_, Qt::PreciseTimer, socket, [socket, response] {
                socket->write(response);
                socket->disconnectFromHost();
            });
        });
        QObject::connect(socket, &QSslSocket::disconnected, socket, &QObject::deleteLater);
        if (acceptConnectProxy_) {
            auto connection = std::make_shared<QMetaObject::Connection>();
            *connection = QObject::connect(socket, &QSslSocket::readyRead, socket, [socket, connection] {
                const auto request = socket->peek(4096);
                const auto end = request.indexOf("\r\n\r\n");
                if (end < 0) return;
                expect(request.startsWith("CONNECT 198.51.100.123:8443 "), "unexpected offline proxy origin");
                socket->read(end + 4);
                QObject::disconnect(*connection);
                socket->write("HTTP/1.1 200 Connection Established\r\n\r\n");
                socket->flush();
                socket->startServerEncryption();
            });
        } else {
            socket->startServerEncryption();
        }
    }

private:
    QSslCertificate certificate_;
    QSslKey key_;
    std::size_t requestCount_{0};
    std::vector<QByteArray> capturedRequests_;
    bool holdResponses_{false};
    std::chrono::milliseconds responseDelay_{};
    bool acceptConnectProxy_{false};
    ReplyMode replyMode_{ReplyMode::Normal};
};

void replaySafeReadsRotateRealTlsDoorsWithinOneDeadline()
{
    EphemeralTlsIdentity identity;
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    for (const auto mode : {LoopbackTlsHttpServer::ReplyMode::Infrastructure503,
            LoopbackTlsHttpServer::ReplyMode::CloseAfterRequest, LoopbackTlsHttpServer::ReplyMode::Normal}) {
        LoopbackTlsHttpServer first(identity.certificate(), identity.privateKey());
        LoopbackTlsHttpServer second(identity.certificate(), identity.privateKey());
        first.replyMode(mode);
        first.holdResponses(mode == LoopbackTlsHttpServer::ReplyMode::Normal);
        QtNetworkClientApi api({.baseUrl = first.baseUrl(), .requestDeadline = std::chrono::milliseconds(400)});
        expect(api.setSignedOrigin(first.baseUrl(), identity.pin()), "first TLS read door refused its signed identity");
        const auto started = std::chrono::steady_clock::now();
        api.setOperationControl({.deadline = started + std::chrono::milliseconds(1500)});
        unsigned rotations = 0U, apiAttempts = 0U;
        const auto result = devour::app::retryConfiguredClientApiDoors(2U, [&] {
            ++apiAttempts;
            return api.fetchProfile(context, DeviceId, bytes(AccessToken), proof(), {});
        }, [](const auto& failed) { return devour::app::configuredClientApiDoorRetryAllowed(failed.error, true); }, [&] {
            ++rotations;
            return api.setSignedOrigin(second.baseUrl(), identity.pin());
        });
        // Qt retries an idempotent GET after unexpected EOF within the same
        // QNetworkReply. Count API attempts independently of that private
        // backend policy; the shared deadline still bounds all raw retries.
        // An authenticated HTTP 503 or held reply has no such EOF retry.
        const bool firstDoorRequests = mode == LoopbackTlsHttpServer::ReplyMode::CloseAfterRequest
            ? first.requestCount() >= 1U : first.requestCount() == 1U;
        expect(result.succeeded() && apiAttempts == 2U && rotations == 1U && firstDoorRequests && second.requestCount() == 1U &&
            std::chrono::steady_clock::now() - started < std::chrono::seconds(2),
            "TLS infrastructure503/closed/held read failed to reach a second authenticated door within the shared budget: mode=" +
                std::to_string(static_cast<unsigned>(mode)) + " error=" +
                std::string(devour::client::clientApiErrorCode(result.error)) + " attempts=" + std::to_string(apiAttempts) +
                " rotations=" + std::to_string(rotations) +
                " first=" + std::to_string(first.requestCount()) + " second=" + std::to_string(second.requestCount()));
    }
    LoopbackTlsHttpServer first(identity.certificate(), identity.privateKey());
    LoopbackTlsHttpServer second(identity.certificate(), identity.privateKey());
    first.holdResponses(true);
    QtNetworkClientApi exhausted({.baseUrl = first.baseUrl(), .requestDeadline = std::chrono::seconds(3)});
    expect(exhausted.setSignedOrigin(first.baseUrl(), identity.pin()), "exhausted TLS read door rejected");
    exhausted.setOperationControl({.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250)});
    const auto timedOut = devour::app::retryConfiguredClientApiDoors(2U, [&] {
        return exhausted.fetchProfile(context, DeviceId, bytes(AccessToken), proof(), {});
    }, [](const auto& failed) { return devour::app::configuredClientApiDoorRetryAllowed(failed.error, true); }, [&] {
        return exhausted.setSignedOrigin(second.baseUrl(), identity.pin());
    });
    expect(timedOut.error == ClientApiError::RequestTimeout && first.requestCount() == 1U && second.requestCount() == 0U,
        "switching read doors restarted the original absolute deadline");

    LoopbackTlsHttpServer mutationFirst(identity.certificate(), identity.privateKey());
    LoopbackTlsHttpServer mutationSecond(identity.certificate(), identity.privateKey());
    mutationFirst.replyMode(LoopbackTlsHttpServer::ReplyMode::Infrastructure503);
    QtNetworkClientApi mutation({.baseUrl = mutationFirst.baseUrl(), .requestDeadline = std::chrono::seconds(3)});
    expect(mutation.setSignedOrigin(mutationFirst.baseUrl(), identity.pin()), "mutation TLS door rejected");
    const auto refused = devour::app::retryConfiguredClientApiDoors(2U, [&] {
        return mutation.reconcileProfile(mutationContext(), DeviceId, ProfileId, ReconcileReason::ManualRepair,
            7U, bytes(AccessToken), proof());
    }, [](const auto& failed) { return devour::app::configuredClientApiDoorRetryAllowed(failed.error, false); }, [&] {
        return mutation.setSignedOrigin(mutationSecond.baseUrl(), identity.pin());
    });
    expect(refused.error == ClientApiError::ServerUnavailable && mutationFirst.requestCount() == 1U &&
        mutationSecond.requestCount() == 0U, "mutation infrastructure503 unexpectedly rotated API doors");
}

void rejectedTlsDoorCanTryAnIndependentlyPinnedOrigin()
{
    EphemeralTlsIdentity oldFirstPin;
    EphemeralTlsIdentity currentFirstIdentity;
    EphemeralTlsIdentity secondIdentity;
    LoopbackTlsHttpServer first(currentFirstIdentity.certificate(), currentFirstIdentity.privateKey());
    LoopbackTlsHttpServer second(secondIdentity.certificate(), secondIdentity.privateKey());
    QtNetworkClientApi api({.baseUrl = first.baseUrl(), .requestDeadline = std::chrono::seconds(2)});
    expect(api.setSignedOrigin(first.baseUrl(), oldFirstPin.pin()), "test first signed door was not selected");
    const auto fetched = devour::app::retryConfiguredClientApiDoors(2U, [&] {
        return api.fetchProfile({.requestId = std::string(RequestId)}, DeviceId, bytes(AccessToken), proof(), {});
    }, [](const auto& result) { return devour::app::configuredClientApiDoorRetryAllowed(result.error, true); }, [&] {
        return api.setSignedOrigin(second.baseUrl(), secondIdentity.pin());
    });
    expect(fetched.succeeded() && first.requestCount() == 0U && second.requestCount() == 1U,
        "local TLS refusal stranded the permitted door or let HTTP reach the wrong pin");
    expect(api.setSignedOrigin(first.baseUrl(), oldFirstPin.pin()), "test first signed door was not selected again");
    const auto mutation = devour::app::retryConfiguredClientApiDoors(2U, [&] {
        return api.reconcileProfile(mutationContext(), DeviceId, ProfileId, ReconcileReason::ManualRepair,
            7U, bytes(AccessToken), proof());
    }, [](const auto& result) { return devour::app::configuredClientApiDoorRetryAllowed(result.error, false); }, [&] {
        return api.setSignedOrigin(second.baseUrl(), secondIdentity.pin());
    });
    expect(mutation.succeeded() && first.requestCount() == 0U && second.requestCount() == 2U,
        "pre-delivery TLS refusal did not rotate the mutation safely to the permitted door");
}

#ifdef _WIN32
void slowUdpHealthProbeLeavesTimeForAuthenticatedTcp()
{
    EphemeralTlsIdentity identity;
    LoopbackTlsHttpServer tcp(identity.certificate(), identity.privateKey());
    tcp.delayResponses(std::chrono::milliseconds(2500));
    tcp.acceptConnectProxy();
    struct RestoreProxy {
        QNetworkProxy previous{QNetworkProxy::applicationProxy()};
        ~RestoreProxy() { QNetworkProxy::setApplicationProxy(previous); }
    } restoreProxy;
    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::HttpProxy,
        QStringLiteral("127.0.0.1"), tcp.serverPort()));
    const auto path = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile binary(path);
    expect(binary.open(QIODevice::ReadOnly), "offline API helper binary missing");
    const auto digest = QCryptographicHash::hash(binary.readAll(), QCryptographicHash::Sha256).toHex().toStdString();
    binary.close();
    QtNetworkClientApi api({.baseUrl = "https://198.51.100.123:8443", .requestDeadline = std::chrono::seconds(5),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .udpHelperPath = std::filesystem::path(path.toStdWString()), .udpHelperExpectedSha256 = digest,
        .trustMode = devour::client::ClientApiTrustMode::SpkiSha256, .spkiSha256 = identity.pin()});

    const auto probe = api.probeOrigin({.requestId = "11111111-2222-4333-8444-555555555559"});
    expect(probe.succeeded() && tcp.requestCount() == 1U,
        "working TCP health probe lost its response budget to silent UDP: " +
            std::string(devour::client::clientApiErrorCode(probe.error)));
}

void shortHealthProbeLeavesUdpAvailableForActivation()
{
    EphemeralTlsIdentity identity;
    const auto path = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile binary(path);
    expect(binary.open(QIODevice::ReadOnly), "offline API helper binary missing");
    const auto digest = QCryptographicHash::hash(binary.readAll(), QCryptographicHash::Sha256).toHex().toStdString();
    binary.close();
    QTcpServer tcpFailure;
    expect(tcpFailure.listen(QHostAddress::LocalHost, 0), "offline TCP failure proxy could not listen");
    unsigned tcpAttempts = 0U;
    QObject::connect(&tcpFailure, &QTcpServer::newConnection, &tcpFailure, [&] {
        if (auto* socket = tcpFailure.nextPendingConnection()) {
            ++tcpAttempts;
            socket->abort();
            socket->deleteLater();
        }
    });
    struct RestoreProxy {
        QNetworkProxy previous{QNetworkProxy::applicationProxy()};
        ~RestoreProxy() { QNetworkProxy::setApplicationProxy(previous); }
    } restoreProxy;
    // The test child never opens sockets. Its documentation-only origin also
    // cannot leave this process through TCP: the proxy closes every CONNECT.
    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::HttpProxy,
        QStringLiteral("127.0.0.1"), tcpFailure.serverPort()));

    const auto configuration = [&] {
        return devour::client::QtNetworkClientApiConfiguration{
            .baseUrl = "https://198.51.100.123:8443", .requestDeadline = std::chrono::seconds(5),
            .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
            .udpHelperPath = std::filesystem::path(path.toStdWString()), .udpHelperExpectedSha256 = digest,
            .trustMode = devour::client::ClientApiTrustMode::SpkiSha256, .spkiSha256 = identity.pin()};
    };
    QtNetworkClientApi afterMiss(configuration());
    expect(!afterMiss.probeOrigin({.requestId = "11111111-2222-4333-8444-555555555555"}).succeeded() && tcpAttempts > 0U,
        "fixture did not observe the bounded UDP miss and TCP failure");
    const auto attemptsAfterFailure = tcpAttempts;
    const auto catalog = afterMiss.fetchCatalog({.requestId = "11111111-2222-4333-8444-555555555558"});
    const auto retry = afterMiss.probeOrigin({.requestId = "11111111-2222-4333-8444-555555555556"});
    QtNetworkClientApi slowUdp(configuration());
    const auto beforeSlow = tcpAttempts;
    const auto lateReply = slowUdp.probeOrigin({.requestId = "11111111-2222-4333-8444-555555555557"});
    expect(catalog.succeeded() && retry.succeeded() && beforeSlow == attemptsAfterFailure && lateReply.succeeded() &&
        tcpAttempts == beforeSlow,
        "a short UDP miss disabled the next attempt or an admissible slow UDP response lost to dead TCP: retry=" +
            std::string(devour::client::clientApiErrorCode(retry.error)) + " catalog=" +
            std::string(devour::client::clientApiErrorCode(catalog.error)) + " slow=" +
            std::string(devour::client::clientApiErrorCode(lateReply.error)));
}
#endif

void tlsPreDeliveryTimeoutCanRotateButAuthenticatedTimeoutCannot()
{
    // Exercise a silent TCP peer within the 100 ms operation budget, after
    // one-time TLS backend/CA initialization has completed for this fixture.
    expect(QSslSocket::supportsSsl(), "TLS backend unavailable for pre-delivery timeout fixture");
    static_cast<void>(QSslConfiguration::defaultConfiguration());
    // A real accepted TCP socket that never speaks TLS reproduces a silent
    // first door. No HTTP or credential can have reached its application.
    QTcpServer silent;
    expect(silent.listen(QHostAddress::LocalHost, 0), "silent TLS fixture could not listen");
    QtNetworkClientApi api({.baseUrl = "https://127.0.0.1:" + std::to_string(silent.serverPort()),
        .requestDeadline = std::chrono::milliseconds(100), .allowInsecureLoopbackForTests = true});
    const auto code = bytes(EnrollmentCode);
    const auto firstDoor = api.createEnrollmentChallenge(mutationContext(), challengeRequest(code));
    expect(firstDoor.error == ClientApiError::TransportFailure,
        "pre-TLS deadline was ambiguous and prevented trying the next trusted door: " +
            std::string(devour::client::clientApiErrorCode(firstDoor.error)));
    LoopbackHttpServer next;
    next.enqueue(jsonResponse(200, "OK", challengeJson()));
    expect(api.setOrigin(next.baseUrl()) && api.createEnrollmentChallenge(mutationContext(), challengeRequest(code)).succeeded(),
        "a silent first door poisoned fresh activation on the next door");

    EphemeralTlsIdentity identity;
    LoopbackTlsHttpServer delivered(identity.certificate(), identity.privateKey());
    delivered.holdResponses(true);
    QtNetworkClientApi authenticated({.baseUrl = delivered.baseUrl(), .requestDeadline = std::chrono::milliseconds(250)});
    expect(authenticated.setSignedOrigin(delivered.baseUrl(), identity.pin()), "pinned timeout fixture origin refused");
    expect(authenticated.fetchCatalog({.requestId = std::string(RequestId)}).error == ClientApiError::RequestTimeout &&
        delivered.requestCount() == 1U,
        "an authenticated lost reply was incorrectly made safe for mutation fan-out");
}

void provisioningReasonsAndRecoveryDelayRemainDistinctAndBound()
{
    LoopbackHttpServer server;
    auto api = makeClient(server);
    auto context = mutationContext();
    unsigned refreshed = 0U;
    context.freshDpopProof = [&](std::string_view token) -> std::optional<std::string> {
        expect(token.empty(), "completion acquired an unrelated access token");
        return std::string(24U, static_cast<char>('j' + refreshed++)) + "." +
            std::string(24U, 'k') + "." + std::string(32U, 'l');
    };
    auto pending = jsonResponse(503, "Working", problemJson(503, "recovery_required"), "application/problem+json");
    pending.headers.emplace_back("Retry-After", "0");
    server.enqueue(pending);
    server.enqueue(jsonResponse(200, "OK", completionJson()));
    expect(api.completeEnrollment(context, ChallengeId, proof()).succeeded() && refreshed == 1U &&
        server.requests().size() == 2U && server.requests()[0].body == server.requests()[1].body &&
        server.requests()[0].headers.at("dpop") != server.requests()[1].headers.at("dpop"),
        "recovery_required did not honor Retry-After with the same operation and fresh proof");
    const auto count = server.requests().size();
    for (const auto& [reason, error] : std::array<std::pair<const char*, ClientApiError>, 3>{{
             {"subscription_inactive", ClientApiError::SubscriptionInactive},
             {"plan_quota_exhausted", ClientApiError::PlanQuotaExhausted},
             {"no_routes", ClientApiError::NoRoutes}}}) {
        auto refused = pending;
        refused.headers.emplace_back("X-RB-Provisioning-Reason", reason);
        server.enqueue(std::move(refused));
        const auto before = server.requests().size();
        expect(api.completeEnrollment(context, ChallengeId, proof()).error == error &&
            server.requests().size() == before + 1U && refreshed == 1U,
            "permanent provisioning refusal entered an automatic recovery retry");
    }
    expect(server.requests().size() == count + 3U, "permanent refusal leaked queued requests");
    server.enqueue(jsonResponse(401, "Unauthorized", problemJson(401, "invalid_dpop_proof"), "application/problem+json"));
    expect(api.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::InvalidDpopProof &&
        devour::client::clientApiErrorCode(ClientApiError::InvalidDpopProof) == "invalid_dpop_proof",
        "signature failure was still reported as replay");
    server.enqueue(jsonResponse(409, "Gone", problemJson(409, "challenge_consumed"), "application/problem+json"));
    expect(api.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::EnrollmentExpired,
        "consumed challenge stayed stuck in pending enrollment");

    auto unbound = pending;
    unbound.body = QByteArray::fromStdString(problemJson(503, "recovery_required", ChallengeId));
    unbound.headers.emplace_back("X-RB-Provisioning-Reason", "subscription_inactive");
    server.enqueue(std::move(unbound));
    expect(api.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::InvalidResponse,
        "provisioning reason bypassed strict request-id binding");
}

void authenticatedDateSuppliesAReceiptRelativeSessionLease()
{
    LoopbackHttpServer server;
    auto api = makeClient(server);
    server.enqueue(jsonResponse(200, "OK", completionJson()));
    auto missingDate = api.completeEnrollment(mutationContext(), ChallengeId, proof());
    expect(missingDate.succeeded() && missingDate.value->session.serverTimeUnixSeconds == 0 &&
        missingDate.value->session.localAccessLeaseSeconds == devour::client::ClientApiUncertainAccessLeaseSeconds &&
        devour::client::localSessionAccessExpiry(missingDate.value->session, 1785154499LL, 86400) == 1785154619LL,
        "missing Date retained a server-clock expiry instead of the bounded local lease");
    auto response = jsonResponse(200, "OK", completionJson());
    response.headers.emplace_back("Date", "Mon, 27 Jul 2026 12:00:00 GMT");
    server.enqueue(std::move(response));
    auto result = api.completeEnrollment(mutationContext(), ChallengeId, proof());
    expect(result.succeeded() && result.value->session.serverTimeUnixSeconds == 1785153600LL &&
        devour::client::localSessionAccessExpiry(result.value->session, 1785153899LL, 86400) == 1785154799LL,
        "Date did not retain the server lease independently of a skewed local clock: error=" +
            std::string(devour::client::clientApiErrorCode(result.error)) + " date=" +
            std::to_string(result.value ? result.value->session.serverTimeUnixSeconds : 0));
}

void healthProbeAuthenticatesBeforeHttpAndDoesNotNeedCatalog()
{
    EphemeralTlsIdentity trusted;
    EphemeralTlsIdentity other;
    LoopbackTlsHttpServer server(trusted.certificate(), trusted.privateKey());
    QtNetworkClientApi api({.baseUrl = server.baseUrl(), .requestDeadline = std::chrono::seconds(3)});
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    expect(api.setSignedOrigin(server.baseUrl(), other.pin()) &&
        api.probeOrigin(context).error == ClientApiError::TlsIntercepted && server.requestCount() == 0U,
        "health probe sent HTTP before the server proved its trusted identity");
    expect(api.setSignedOrigin(server.baseUrl(), trusted.pin()) && api.probeOrigin(context).succeeded() &&
        server.requestCount() == 1U, "authenticated independent health probe required a catalog response");
}

void signedOriginsAuthenticateBeforeCredentials()
{
    expect(QSslSocket::supportsSsl(), "TLS backend unavailable for SPKI fixture");
    EphemeralTlsIdentity identity;
    const auto original = identity.certificate();
    const auto renewed = identity.certificate();
    LoopbackTlsHttpServer first(original, identity.privateKey());
    LoopbackTlsHttpServer second(renewed, identity.privateKey());
    LoopbackTlsHttpServer expired(identity.certificate(true), identity.privateKey());
    EphemeralTlsIdentity unrelated;
    LoopbackTlsHttpServer other(unrelated.certificate(), unrelated.privateKey());
    QtNetworkClientApi client({.baseUrl = "https://compiled.invalid",
        .requestDeadline = std::chrono::seconds(3)});
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const auto fetch = [&] { return client.fetchSignedResource(context,
        ClientSignedResource::ClientConfig, DeviceId, token, proof(), {}); };
    expect(client.setSignedOrigin(first.baseUrl(), identity.pin()), "valid SPKI origin rejected");
    expect(fetch().succeeded() && first.requestCount() == 1, "valid SPKI fixture rejected");
    expect(fetch().succeeded() && first.requestCount() == 2, "second pinned handshake failed");
    expect(client.setSignedOrigin(second.baseUrl(), identity.pin()) && fetch().succeeded() &&
        second.requestCount() == 1, "certificate renewal retaining SPKI rejected");
    expect(!client.setSignedOrigin("http://127.0.0.1:1234", identity.pin()) &&
        !client.setSignedOrigin("https://origin.invalid/path", identity.pin()) &&
        !client.setSignedOrigin(first.baseUrl(), "sha256/invalid"), "unsafe signed origin accepted");
    expect(fetch().succeeded() && second.requestCount() == 2, "invalid update altered pinned origin");
    expect(client.setSignedOrigin(other.baseUrl(), identity.pin()) &&
        fetch().error == ClientApiError::TlsIntercepted && other.requestCount() == 0,
        "credentials reached unrelated SPKI");
    expect(client.setSignedOrigin(first.baseUrl(), EphemeralTlsIdentity::pinOf(original.toDer())) &&
        fetch().error == ClientApiError::TlsIntercepted && first.requestCount() == 2,
        "leaf certificate digest was accepted as SPKI or credentials leaked");
    expect(client.setSignedOrigin(first.baseUrl(), identity.rawKeyPin()) &&
        fetch().error == ClientApiError::TlsIntercepted && first.requestCount() == 2,
        "non-SPKI key bytes were accepted or credentials leaked");
    expect(client.setSignedOrigin(expired.baseUrl(), identity.pin()) &&
        fetch().error == ClientApiError::TlsIntercepted && expired.requestCount() == 0,
        "expired pinned certificate accepted or credentials leaked");
    expect(client.setOrigin(first.baseUrl()) && fetch().error == ClientApiError::TlsIntercepted &&
        first.requestCount() == 2, "setOrigin retained signed pin instead of compiled CA trust");
}

void lostAuthenticatedUdpResponseUsesFreshProofOnHttps()
{
#ifdef _WIN32
    struct ObservationEvent {
        HANDLE handle{CreateEventW(nullptr, TRUE, FALSE, L"Local\\DevourApiDpopReplayRegression")};
        ~ObservationEvent() { if (handle) CloseHandle(handle); }
    } udpObserved;
    expect(udpObserved.handle && ResetEvent(udpObserved.handle), "synthetic UDP observation event unavailable");
    EphemeralTlsIdentity identity;
    LoopbackTlsHttpServer server(identity.certificate(), identity.privateKey());
    const auto path = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile binary(path);
    expect(binary.open(QIODevice::ReadOnly), "synthetic UDP helper missing; build devour_client_api_udp_test_helper");
    const auto digest = QCryptographicHash::hash(binary.readAll(), QCryptographicHash::Sha256).toHex().toStdString();
    binary.close();
    QtNetworkClientApi client({.baseUrl = server.baseUrl(), .requestDeadline = std::chrono::seconds(3),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .udpHelperPath = std::filesystem::path(path.toStdWString()), .udpHelperExpectedSha256 = digest,
        .trustMode = devour::client::ClientApiTrustMode::SpkiSha256, .spkiSha256 = identity.pin()});
    const auto oldProof = std::string(24U, 'L') + ".eyJqdGkiOiJ1ZHAtb25lIn0." + std::string(32U, 's');
    const auto newProof = std::string(24U, 'T') + ".eyJqdGkiOiJ0Y3AtdHdvIn0." + std::string(32U, 's');
    // Production correctly refuses loopback for UDP. Exercise the real child
    // with a documentation-only address; this synthetic helper never networks.
    // Then verify the HTTPS retry separately through the local TLS fixture.
    devour::client::QtClientApiUdpRequest accepted{
        .method = "POST",
        .url = QUrl("https://198.51.100.123:8443/v1/profile/reconcile"),
        .headers = {{"X-Request-ID", QByteArray::fromStdString(std::string(RequestId))},
            {"Idempotency-Key", QByteArray::fromStdString(std::string(IdempotencyKey))},
            {"Authorization", QByteArray::fromStdString("DPoP " + std::string(AccessToken))},
            {"DPoP", QByteArray::fromStdString(oldProof)}},
        .body = "{\"profile_id\":\"55555555-5555-4555-8555-555555555555\",\"reason\":\"manual_repair\",\"last_accepted_version\":7}",
        .deadline = std::chrono::milliseconds(1000),
        .trustMode = devour::client::ClientApiTrustMode::SpkiSha256,
        .spkiSha256 = identity.pin(),
    };
    const auto lost = devour::client::performQtClientApiUdpRequest(
        {.helperPath = std::filesystem::path(path.toStdWString()), .expectedSha256 = digest}, accepted);
    expect(lost.error == devour::client::QtClientApiUdpError::Unavailable &&
        !devour::client::qtClientApiUdpRequestKnownNotDelivered(lost) &&
        WaitForSingleObject(udpObserved.handle, 0) == WAIT_OBJECT_0,
        "synthetic accepted UDP mutation did not lose its response: local=" +
            std::to_string(static_cast<unsigned>(lost.localFailure)) +
            " native=" + std::to_string(lost.nativeError));
    QtNetworkClientApi ambiguous({.baseUrl = "https://198.51.100.123:8443", .requestDeadline = std::chrono::seconds(1),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .udpHelperPath = std::filesystem::path(path.toStdWString()), .udpHelperExpectedSha256 = digest,
        .trustMode = devour::client::ClientApiTrustMode::SpkiSha256, .spkiSha256 = identity.pin()});
    unsigned ambiguousRegenerated = 0U;
    const ClientRequestContext ambiguousContext{.requestId = std::string(RequestId), .idempotencyKey = std::string(IdempotencyKey),
        .freshDpopProof = [&](std::string_view) -> std::optional<std::string> { ++ambiguousRegenerated; return newProof; }};
    expect(ambiguous.reconcileProfile(ambiguousContext, DeviceId, ProfileId, ReconcileReason::ManualRepair,
        7U, bytes(AccessToken), oldProof).error == ClientApiError::RequestTimeout && ambiguousRegenerated == 0U &&
        server.requestCount() == 0U, "ambiguous delivered UDP request immediately fanned out over TCP");
    expect(ResetEvent(udpObserved.handle) != FALSE, "synthetic UDP event reset failed");
    unsigned regenerated = 0U;
    ClientRequestContext context{.requestId = std::string(RequestId), .idempotencyKey = std::string(IdempotencyKey),
        .freshDpopProof = [&](const std::string_view token) -> std::optional<std::string> {
            expect(token == AccessToken, "transport retry substituted another token");
            ++regenerated; return newProof;
        }};
    const auto result = client.reconcileProfile(context, DeviceId, ProfileId, ReconcileReason::ManualRepair,
        7U, bytes(AccessToken), oldProof);
    expect(result.succeeded() && regenerated == 1U && server.requestCount() == 1U,
        "known pre-delivery UDP refusal did not produce exactly one fresh-proof HTTPS retry: error=" +
            std::to_string(static_cast<unsigned>(result.error)) +
            " generated=" + std::to_string(regenerated) +
            " requests=" + std::to_string(server.requestCount()));
    const auto wire = server.capturedRequests().back();
    const auto lower = wire.toLower();
    const auto headerValue = [&](const QByteArray& name) {
        for (const auto& row : wire.left(wire.indexOf("\r\n\r\n")).split('\n')) {
            const auto colon = row.indexOf(':');
            if (colon > 0 && row.left(colon).toLower() == name) return row.mid(colon + 1).trimmed();
        }
        return QByteArray{};
    };
    expect(wire.startsWith("POST /v1/profile/reconcile ") &&
        headerValue("dpop") == QByteArray::fromStdString(newProof) && !wire.contains(QByteArray::fromStdString(oldProof)) &&
        lower.contains(QByteArray::fromStdString("idempotency-key: " + std::string(IdempotencyKey))) &&
        lower.contains(QByteArray::fromStdString("x-request-id: " + std::string(RequestId))) &&
        wire.contains(QByteArray::fromStdString("DPoP " + std::string(AccessToken))) &&
        wire.endsWith("{\"profile_id\":\"55555555-5555-4555-8555-555555555555\",\"reason\":\"manual_repair\",\"last_accepted_version\":7}"),
        "HTTPS retry changed body/idempotency/token or replayed the old DPoP");

    // No issuer means independently trusted HTTPS FIRST, with an unused proof.
    // A kernel event proves that the synthetic UDP helper never receives it.
    expect(ResetEvent(udpObserved.handle) != FALSE, "synthetic UDP event reset failed");
    QtNetworkClientApi opaque({.baseUrl = server.baseUrl(), .requestDeadline = std::chrono::seconds(3),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .udpHelperPath = std::filesystem::path(path.toStdWString()), .udpHelperExpectedSha256 = digest,
        .trustMode = devour::client::ClientApiTrustMode::SpkiSha256, .spkiSha256 = identity.pin()});
    const auto opaqueProof = std::string(24U, 'L') + ".eyJqdGkiOiJvcGFxdWUtdW51c2VkIn0." + std::string(32U, 's');
    context.freshDpopProof = {};
    expect(opaque.reconcileProfile(context, DeviceId, ProfileId, ReconcileReason::ManualRepair,
        7U, bytes(AccessToken), opaqueProof).succeeded() && server.requestCount() == 2U &&
        WaitForSingleObject(udpObserved.handle, 0) == WAIT_TIMEOUT &&
        server.capturedRequests().back().contains(QByteArray::fromStdString(opaqueProof)),
        "opaque proof was sent to UDP or could not use independently trusted HTTPS first");
    // Once UDP really has been attempted, failed, invalid, unchanged or
    // throwing issuers must still refuse any replay to HTTPS.
    QtNetworkClientApi unavailable({.baseUrl = server.baseUrl(), .requestDeadline = std::chrono::seconds(3),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .trustMode = devour::client::ClientApiTrustMode::SpkiSha256, .spkiSha256 = identity.pin()});
    const auto blocked = [&] {
        return unavailable.reconcileProfile(context, DeviceId, ProfileId, ReconcileReason::ManualRepair,
            7U, bytes(AccessToken), oldProof).error == ClientApiError::TransportFailure && server.requestCount() == 2U;
    };
    context.freshDpopProof = [](std::string_view) -> std::optional<std::string> { return std::nullopt; };
    expect(blocked(), "failed proof factory sent old credentials");
    context.freshDpopProof = [](std::string_view) -> std::optional<std::string> { return "invalid"; };
    expect(blocked(), "invalid regenerated proof reached HTTPS");
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> { return oldProof; };
    expect(blocked(), "unchanged regenerated proof reached HTTPS");
    context.freshDpopProof = [](std::string_view) -> std::optional<std::string> { throw std::runtime_error("synthetic proof refusal"); };
    expect(blocked(), "throwing proof factory replayed old credentials");
    unavailable.setOperationControl({.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250)});
    bool deadlineFactoryRan = false;
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> {
        deadlineFactoryRan = true;
        std::this_thread::sleep_for(std::chrono::milliseconds(300)); return newProof;
    };
    expect(unavailable.reconcileProfile(context, DeviceId, ProfileId, ReconcileReason::ManualRepair,
        7U, bytes(AccessToken), oldProof).error == ClientApiError::RequestTimeout &&
        server.requestCount() == 2U && deadlineFactoryRan, "proof regeneration reset the original operation deadline");
    std::stop_source cancellation;
    unavailable.setOperationControl({.stopToken = cancellation.get_token()});
    context.freshDpopProof = [&](std::string_view) -> std::optional<std::string> {
        cancellation.request_stop(); return newProof;
    };
    expect(unavailable.reconcileProfile(context, DeviceId, ProfileId, ReconcileReason::ManualRepair,
        7U, bytes(AccessToken), oldProof).error == ClientApiError::Cancelled && server.requestCount() == 2U,
        "proof regeneration ignored cancellation or sent HTTPS after cancellation");
#endif
}

void localHelperAbortHasNumericExitDiagnosticsAndNoFalseTimeout()
{
#ifdef _WIN32
    const auto path = QCoreApplication::applicationDirPath() + "/devour_client_api_udp_test_helper.exe";
    QFile binary(path);
    expect(binary.open(QIODevice::ReadOnly), "valid local-abort helper fixture missing");
    const auto digest = QCryptographicHash::hash(binary.readAll(), QCryptographicHash::Sha256).toHex().toStdString();
    binary.close();
    QTemporaryDir temporary;
    expect(temporary.isValid(), "local-abort diagnostic test directory unavailable");
    const auto directory = QDir(temporary.path()).filePath("diagnostics");
    expect(devour::diagnostics::start({.directory = std::filesystem::path(directory.toStdWString())}),
        "local-abort diagnostic test sink did not start");
    struct StopDiagnostics {
        ~StopDiagnostics() { devour::diagnostics::stop(); }
    } stopDiagnostics;
    // A documentation-only origin satisfies the unchanged IPv4 admission.
    // The real fixture only reads stdin and terminates; it never networks.
    // No independent TCP pin means this operation cannot open a TCP socket.
    QtNetworkClientApi api({.baseUrl = "https://198.51.100.123:8443", .requestDeadline = std::chrono::seconds(3),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .udpHelperPath = std::filesystem::path(path.toStdWString()), .udpHelperExpectedSha256 = digest,
        .trustMode = devour::client::ClientApiTrustMode::LeafSha256, .leafCertificateSha256 = std::string(64U, 'a')});
    const auto started = std::chrono::steady_clock::now();
    const auto result = api.fetchProfile({.requestId = std::string(RequestId)}, DeviceId,
        bytes(AccessToken), proof(), "\"local-abort\"");
    expect(result.error == ClientApiError::TransportFailure && !result.value &&
        std::chrono::steady_clock::now() - started < std::chrono::seconds(2),
        "local helper abort consumed the request deadline or became API RequestTimeout");
    expect(api.fetchProfile({.requestId = std::string(RequestId)}, DeviceId, bytes(AccessToken), proof(),
        "\"schema2-tls-intercepted\"").error == ClientApiError::TlsIntercepted,
        "helper TLS verification refusal was still reported as a request timeout");
    devour::diagnostics::stop();
    bool sawCause = false, sawResult = false, sawTlsCause = false, sawTlsResult = false;
    const QDir logs(directory);
    for (const auto& filename : logs.entryList({QStringLiteral("*.jsonl")}, QDir::Files, QDir::Name)) {
        QFile log(logs.filePath(filename));
        expect(log.open(QIODevice::ReadOnly), "local-abort synthetic diagnostic log unavailable");
        const auto encoded = log.readAll();
        expect(!encoded.contains("198.51.100.123") && !encoded.contains(QByteArray::fromStdString(proof())) &&
            !encoded.contains(QByteArray::fromStdString(std::string(AccessToken))) &&
            !encoded.contains("local-abort") && !encoded.contains(path.toUtf8()),
            "local-abort diagnostic exposed an origin, proof, token, payload or helper path");
        for (const auto& line : encoded.split('\n')) {
            if (line.trimmed().isEmpty()) continue;
            const auto record = Json::parse(line.toStdString());
            const auto& fields = record.at("fields");
            if (record.at("event") == "api_udp_diagnostics") {
                sawCause = sawCause || (fields.contains("helper_exit_code") && fields.at("error") == static_cast<std::uint64_t>(
                    devour::client::QtClientApiUdpLocalFailure::HelperExited) &&
                    fields.at("system_error") == ERROR_PROCESS_ABORTED &&
                    fields.at("helper_exit_code") == 0xE0000107U && fields.at("udp_diagnostics_available") == 0U);
                sawTlsCause = sawTlsCause || (fields.at("udp_helper_error") == static_cast<std::uint64_t>(
                    devour::client::QtClientApiUdpHelperError::TlsVerification) && fields.at("udp_diagnostics_available") == 1U &&
                    fields.at("udp_failure_stage") == 4U && fields.at("udp_accepted_datagrams") == 3U);
            }
            if (record.at("event") == "api_request_result") {
                sawResult = sawResult || fields.at("api_error") == static_cast<std::uint64_t>(ClientApiError::TransportFailure);
                sawTlsResult = sawTlsResult || fields.at("api_error") == static_cast<std::uint64_t>(ClientApiError::TlsIntercepted);
            }
            for (const auto& field : fields.items()) {
                expect(field.value().is_number_unsigned(), "local-abort diagnostic contains a nonnumeric field");
            }
        }
    }
    expect(sawCause && sawResult && sawTlsCause && sawTlsResult,
        "API diagnostic omitted the actual child exit code, helper TLS cause, socket evidence or typed result");
#endif
}

void unavailableQuicFallsBackOnlyToAnAuthenticatedSpki()
{
    EphemeralTlsIdentity trusted;
    EphemeralTlsIdentity unrelated;
    LoopbackTlsHttpServer first(trusted.certificate(), trusted.privateKey());
    LoopbackTlsHttpServer renewed(trusted.certificate(), trusted.privateKey());
    const ClientRequestContext context{.requestId = std::string(RequestId),
        .freshDpopProof = [](std::string_view) { return std::optional<std::string>{proof() + "r"}; }};
    const auto token = bytes(AccessToken);
    const auto fetch = [&](QtNetworkClientApi& api) { return api.fetchSignedResource(context,
        ClientSignedResource::ClientConfig, DeviceId, token, proof(), {}); };
    const auto bootstrapDigestHex = QByteArray::fromBase64(
        QByteArray::fromStdString(trusted.pin().substr(7U))).toHex().toStdString();
    const auto composedBootstrapPin = devour::app::configuredClientApiSpkiPin(bootstrapDigestHex);

    // No usable UDP helper represents a transport outage, not an authorization
    // to trust the platform CA or send the request before checking the pin.
    QtNetworkClientApi bootstrap({.baseUrl = first.baseUrl(), .requestDeadline = std::chrono::seconds(3),
        .allowInsecureLoopbackForTests = true,
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .trustMode = devour::client::ClientApiTrustMode::LeafSha256,
        .leafCertificateSha256 = std::string(64U, 'a'), .tcpFallbackSpkiSha256 = composedBootstrapPin});
    expect(!bootstrap.setOrigin("http://127.0.0.1:1234"), "QUIC/TCP fallback accepted a plaintext test origin");
    expect(fetch(bootstrap).succeeded() && first.requestCount() == 1U,
        "unavailable UDP prevented bootstrap HTTPS with independently trusted SPKI");
    expect(bootstrap.setOrigin(renewed.baseUrl()) && fetch(bootstrap).succeeded() && renewed.requestCount() == 1U,
        "HTTPS fallback tied SPKI to the old certificate instead of its public key");

    QtNetworkClientApi wrongPin({.baseUrl = first.baseUrl(), .requestDeadline = std::chrono::seconds(3),
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .trustMode = devour::client::ClientApiTrustMode::LeafSha256,
        .leafCertificateSha256 = std::string(64U, 'a'), .tcpFallbackSpkiSha256 = unrelated.pin()});
    expect(fetch(wrongPin).error == ClientApiError::TlsIntercepted && first.requestCount() == 1U,
        "TCP fallback sent credentials to an unrelated SPKI");
    expect(wrongPin.setSignedOrigin(first.baseUrl(), trusted.pin()) && fetch(wrongPin).succeeded() &&
        first.requestCount() == 2U, "signed-origin SPKI was replaced by the bootstrap fallback pin");

    std::string dns = renewed.baseUrl();
    dns.replace(dns.find("127.0.0.1"), std::string("127.0.0.1").size(), "localhost");
    expect(bootstrap.setSignedOrigin(dns, trusted.pin()) && fetch(bootstrap).succeeded() && renewed.requestCount() == 2U,
        "valid signed DNS origin unsupported by UDP could not use authenticated TCP");
    std::stop_source cancellation;
    cancellation.request_stop();
    bootstrap.setOperationControl({.stopToken = cancellation.get_token()});
    expect(fetch(bootstrap).error == ClientApiError::Cancelled && renewed.requestCount() == 2U,
        "cancelled QUIC operation retried over TCP");
}

#ifdef _WIN32
class UpgradeProtectionIo final : public devour::agent::IWindowsProtectionStateFileIo {
public:
    using File = devour::agent::WindowsProtectionStateFile;
    using Error = devour::agent::WindowsProtectionStateFileIoError;
    Error lock() override { return Error::None; }
    devour::agent::WindowsProtectionStateFileRead readProtected(const File file, const std::size_t maximum) override
    {
        const auto& content = files[file == File::Record ? 0U : 1U];
        if (!content) return {.error = Error::NotFound};
        if (content->size() > maximum) return {.error = Error::Oversize};
        return {.bytes = *content};
    }
    Error writeAtomicProtected(const File file, const std::span<const std::uint8_t> content) override
    {
        ++writes; files[file == File::Record ? 0U : 1U] = std::vector<std::uint8_t>(content.begin(), content.end());
        return Error::None;
    }
    std::array<std::optional<std::vector<std::uint8_t>>, 2U> files;
    unsigned writes{0U};
};

class UpgradeProtectionNative final : public devour::agent::IWindowsProtectionCoordinatorNative {
public:
    static constexpr std::string_view Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    devour::agent::WindowsClientUserPolicy policy{
        .allowedSids = {std::string(Sid)}, .knownSids = {std::string(Sid)}, .legacySid = std::string(Sid), .epoch = 9U};
    devour::agent::protection::ProtectionError admitUserCommand(const devour::agent::AuthenticatedDiagnosticActor& actor,
        const devour::agent::LocalAgentWireRequest& request, const devour::agent::protection::JournalRecord& record,
        const devour::agent::protection::Generation& captured) override
    {
        using namespace devour::agent;
        return admitWindowsUserCommand(policy, Sid, actor, record, windowsUserCommandForAgentCommand(request.command),
            captured.value, true, true) == WindowsUserAdmission::Allowed
            ? protection::ProtectionError::None : protection::ProtectionError::CleanupRequired;
    }
    bool hasUserScopes() const noexcept override { return true; }
    bool cleanHandoffNativeProof() override { return true; }
    devour::agent::protection::ClockSample trustedClock() override
    {
        devour::agent::protection::Digest32 boot{}; boot.fill(7U);
        return {.bootIdDigest = boot, .bootElapsedMs = 100'000U, .wallUnixSeconds = 1'791'461'220U, .trusted = true};
    }
    devour::agent::WindowsProtectionObservation observeProtection() override
    { return {.state = devour::agent::WindowsProtectionObservedState::CleanOpen}; }
    bool guardedEngineAvailable(const std::optional<devour::agent::LocalAgentSessionSelection>&) override { return true; }
    devour::agent::WindowsProtectionSelectionProofResult originalSelectionProof(
        const std::optional<devour::agent::LocalAgentSessionSelection>&) override { return {}; }
    devour::agent::protection::ConnectionReadinessEvidence readinessEvidence() override { return {}; }
    devour::agent::protection::ProtectionError armAndObserveBlock(const devour::agent::protection::Generation&) override
    { ++mutations; return devour::agent::protection::ProtectionError::CleanupRequired; }
    devour::agent::protection::ProtectionError stopAllAndProveClean(devour::agent::protection::ProtectionReleaseReason,
        const devour::agent::protection::Generation&) override
    { ++mutations; return devour::agent::protection::ProtectionError::CleanupRequired; }
    devour::agent::protection::ProtectionError releaseOwnedGuard(devour::agent::protection::ProtectionReleaseReason,
        const devour::agent::protection::Generation&) override
    { ++mutations; return devour::agent::protection::ProtectionError::CleanupRequired; }
    devour::agent::protection::ProtectionError resumeOriginalSelection(const devour::agent::protection::SelectionReference&,
        const devour::agent::protection::Generation&) override
    { ++mutations; return devour::agent::protection::ProtectionError::CleanupRequired; }
    unsigned mutations{0U};
};

class UpgradeAgent final : public devour::agent::ILocalAgentClient {
public:
    explicit UpgradeAgent(devour::agent::WindowsProtectionCoordinator& value)
        : coordinator(value), actor(devour::agent::DiagnosticActorTestFixture::forSid(UpgradeProtectionNative::Sid, 9U)) { }
    devour::agent::LocalAgentCapabilities capabilities() override { return {}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override
    { return {.error = devour::agent::LocalAgentError::Unavailable}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        using namespace devour::agent;
        ++statusReads;
        LocalAgentWireRequest request{.command = LocalAgentCommand::SessionStatus,
            .context = {.requestId = std::string(RequestId), .deadlineUnixMilliseconds = 1'000'000}};
        auto response = coordinator.handle(actor, request, coordinator.captureGeneration(), [&] {
            ++legacyDispatches;
            return LocalAgentWireResponse{.requestId = request.context.requestId,
                .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected}};
        });
        if (response.session) {
            provedDisconnected = response.session->succeeded() &&
                response.session->state == LocalAgentConnectionState::Disconnected;
            return std::move(*response.session);
        }
        // The .74 typed-admission path is intentionally not a successful
        // default Disconnected session when native admission denied the read.
        return {.error = LocalAgentError::Rejected, .sessionError = LocalAgentSessionError::CleanupFailure,
            .state = LocalAgentConnectionState::CleanupRequired};
    }
    devour::agent::WindowsProtectionCoordinator& coordinator;
    devour::agent::AuthenticatedDiagnosticActor actor;
    unsigned statusReads{0U};
    unsigned legacyDispatches{0U};
    bool provedDisconnected{false};
};

class UpgradePolicyClock final : public devour::profile::IWallClock {
public:
    std::chrono::system_clock::time_point now() const override { return time; }
    std::chrono::system_clock::time_point time = std::chrono::sys_days(std::chrono::year{2026}/10/8) +
        std::chrono::hours(12) + std::chrono::minutes(1);
};

class UpgradePolicyFloor final : public devour::profile::IManifestVersionStore {
public:
    devour::profile::VersionDecision checkAndAdvance(const std::string_view id, const std::uint64_t version,
        const std::span<const std::uint8_t, 32U> digest) override
    {
        const auto key = std::string(id);
        const auto found = rows.find(key);
        const std::array<std::uint8_t, 32U> value = [&] {
            std::array<std::uint8_t, 32U> copy{}; std::copy(digest.begin(), digest.end(), copy.begin()); return copy;
        }();
        if (found != rows.end()) {
            if (version < found->second.first) return devour::profile::VersionDecision::Rollback;
            if (version == found->second.first) return found->second.second == value
                ? devour::profile::VersionDecision::Idempotent : devour::profile::VersionDecision::Conflict;
        }
        rows[key] = {version, value}; return devour::profile::VersionDecision::Advanced;
    }
    std::map<std::string, std::pair<std::uint64_t, std::array<std::uint8_t, 32U>>> rows;
};

void activated073CacheUpgradeReachesApiAndKeyFallbackWithoutNetworkMutation()
{
    using namespace devour::agent;
    using namespace devour::profile;
    using namespace devour::client;
    // The production stores admit the canonical native TEMP boundary. Resolve
    // that OS boundary before appending this isolated child, as the routing
    // fixtures do; a Qt display path is not a storage authority.
    const auto temporaryRoot = resolveWindowsKnownFolderStorageRoot(
        std::filesystem::temp_directory_path().lexically_normal().make_preferred());
    expect(temporaryRoot.held != nullptr, "cannot resolve upgrade fixture parent: reason=" +
        std::to_string(temporaryRoot.refusalReason) + " native=" + std::to_string(temporaryRoot.nativeError));
    QTemporaryDir temporary(QString::fromStdWString((temporaryRoot.path / "devour-api-upgrade-XXXXXX").wstring()));
    expect(temporary.isValid(), "upgrade fixture directory unavailable");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    const auto admitted = admitWindowsStateStoragePath(root);
    expect(admitted.route == WindowsStateStorageRoute::CurrentUser && admitted.held != nullptr,
        "upgrade fixture is not canonical current-user storage: reason=" + std::to_string(admitted.refusalReason) +
            " native=" + std::to_string(admitted.nativeError));

    // Write the existing .73 credential and public-cache formats, then reopen
    // them in new objects. No production identity, key or network is used.
    auto encryption = generateAgentEncryptionIdentity();
    expect(encryption.loaded(), "synthetic activated agent identity failed");
    auto identity = generateDeviceIdentityForAgent(encryption.material->identity);
    expect(identity.generated(), "synthetic activated device identity failed");
    const EnrolledDeviceCredentials credentials{.identity = std::move(*identity.identity),
        .deviceId = std::string(DeviceId), .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId), .refreshCredential = SecretBytes(bytes(RefreshCredential))};
    WindowsDpapiDeviceCredentialStore oldCredentials(root / "credentials");
    const auto credentialSave = oldCredentials.save(credentials);
    expect(credentialSave == DeviceCredentialStoreError::None, "old activated credential format not written: error=" +
        std::to_string(static_cast<unsigned>(credentialSave)));
    WindowsDpapiDeviceCredentialStore upgradedCredentials(root / "credentials");
    const auto restoredIdentity = upgradedCredentials.load();
    expect(restoredIdentity.loaded() && restoredIdentity.credentials->deviceId == DeviceId &&
        devour::app::clientApiDiscoveryCredentialsCompatible(*restoredIdentity.credentials, encryption.material->identity),
        "activated identity did not survive the upgrade fixture");

    const auto oldPolicyDocument = w1FixtureBytes(QStringLiteral("client-config-golden.json")).toStdString();
    FileManifestCache oldCache(root / "client-config", 64U * 1024U);
    expect(oldCache.store(DeviceId, oldPolicyDocument) == ManifestCacheError::None, "old public policy format not saved");
    constexpr Ed25519PublicKey publicSigningKey{
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
        0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
    const TrustedSigningKeys keys{{"rfc8032-w1-client-config-test", publicSigningKey}};
    UpgradePolicyClock policyClock;
    UpgradePolicyFloor policyFloor;
    SignedPolicyTrustService oldTrust({.currentClientVersion = {0U, 3U, 73U}, .deviceId = std::string(DeviceId)},
        keys, policyFloor, policyClock);
    expect(oldTrust.acceptClientConfig(oldPolicyDocument).accepted(), "old signed policy was not accepted before upgrade");
    policyClock.time += std::chrono::minutes(6);
    SignedPolicyTrustService newTrust({.currentClientVersion = {0U, 3U, 75U}, .deviceId = std::string(DeviceId)},
        keys, policyFloor, policyClock);
    FileManifestCache newCache(root / "client-config", 64U * 1024U);
    const auto policy = newTrust.acceptCachedClientConfig(newCache.load(DeviceId).document);
    expect(policy.authenticated() && policy.error == SignedPolicyError::Expired && policy.config &&
        !policy.config->riskyOperationsAllowed({0U, 3U, 75U}, policyClock.now()),
        "expired authenticated .73 policy lost routing hints or granted expired authorization");
    const Json oldCatalog{
        {"schema", 1}, {"issued_at", "2026-07-28T10:11:12Z"}, {"expires_at", "2026-07-28T10:16:12Z"},
        {"minimum_client_version", "0.2.0"}, {"protocols", Json::array({"wireguard"})},
        {"signature", {{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"}, {"key_id", "catalog-2026-07"},
            {"value", "+Ya9Zf477CtmN762fveS0462WQUVkhBOdzYnpjux9bcHkN77krzBLvLIaWRvG+AC+N2AvhhDJfsw0+KpejvTDg=="}}}};
    constexpr std::string_view catalogId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    FileManifestCache catalogCache(root / "catalog", 64U * 1024U);
    expect(catalogCache.store(catalogId, oldCatalog.dump()) == ManifestCacheError::None, "old public catalog not saved");
    CatalogTrustService catalogTrust({.stateId = std::string(catalogId), .currentClientVersion = {0U, 3U, 75U},
        .supportedProtocols = {"wireguard"}}, {{"catalog-2026-07", publicSigningKey}}, policyFloor, policyClock);
    expect(catalogTrust.accept(catalogCache.load(catalogId).document).error == CatalogError::Expired,
        "upgrade fixture did not reproduce catalog trust error 17 without changing TLS or signed-policy trust");

    auto ioOwner = std::make_shared<UpgradeProtectionIo>();
    auto& io = *ioOwner;
    WindowsProtectionStateStore protectionStore(ioOwner);
    UpgradeProtectionNative native;
    protection::JournalRecord installed;
    installed.mode = protection::ProtectionMode::Normal;
    installed.phase = protection::ProtectionPhase::IdleOpen;
    installed.generation.machineSessionId.fill(73U); installed.generation.value = 15U; installed.generationFloor = 14U;
    installed.clockAnchor = native.trustedClock();
    const auto intent = prepareWindowsProtectionUninstallIntent(installed, protection::ProtectionReleaseReason::AdministrativeRecovery);
    expect(intent.has_value(), "old installer maintenance intent refused");
    const auto completed = completeWindowsProtectionUninstallIntent(*intent, true);
    expect(completed && protectionStore.saveRecord(*completed, {}).saved(), "old completed maintenance state was not seeded");
    WindowsProtectionCoordinator coordinator(protectionStore, native, {.machineSessionId = installed.generation.machineSessionId});
    expect(coordinator.initialize().error == protection::ProtectionError::None, "new coordinator did not normalize completed maintenance");
    UpgradeAgent agent(coordinator);
    const auto writesBeforeRead = io.writes;
    const auto captured = devour::app::captureClientApiTunnelRoute(agent);
    expect(captured.available && !captured.required && !captured.route && agent.statusReads == 1U &&
        agent.legacyDispatches == 0U && agent.provedDisconnected &&
        native.mutations == 0U && io.writes == writesBeforeRead,
        "activated upgrade was denied before HTTP or its status observation mutated protection");

    EphemeralTlsIdentity trusted;
    const auto trustedCertificate = trusted.certificate();
    LoopbackTlsHttpServer keyDoor(trustedCertificate, trusted.privateKey());
    EphemeralTlsIdentity untrusted;
    LoopbackTlsHttpServer refusedOne(untrusted.certificate(), untrusted.privateKey());
    LoopbackTlsHttpServer refusedTwo(untrusted.certificate(), untrusted.privateKey());
    const devour::app::ConfiguredClientBootstrapOrigins keyHints{.origins = {keyDoor.baseUrl()}};
    expect(devour::app::saveClientBootstrapOrigins(root, keyHints), "old key fallback hints not saved");
    const auto restoredHints = devour::app::loadClientBootstrapOrigins(root);
    expect(restoredHints.origins == keyHints.origins, "old key fallback hints did not survive upgrade");
    QtNetworkClientApi api({.baseUrl = restoredHints.origins.front(), .requestDeadline = std::chrono::seconds(3),
        .trustMode = ClientApiTrustMode::SpkiSha256, .spkiSha256 = trusted.pin()});
    expect(api.setTunnelRoute(captured.required, captured.route), "captured direct route rejected");
    devour::app::ConfiguredClientApiDoorPosition position{true, 0U};
    // Public .example policy origins are represented by isolated loopback TLS
    // transports. Keep the signed pins verbatim. Each signed door may prove
    // its own identity without authorizing the older bootstrapped key door.
    const std::array<std::string, 2U> transportOrigins{refusedOne.baseUrl(), refusedTwo.baseUrl()};
    const auto select = [&] {
        return position.signedPolicy
            ? api.setSignedOrigin(transportOrigins.at(position.index), policy.config->apiEndpoints.at(position.index).pin)
            : api.setOrigin(restoredHints.origins.at(position.index));
    };
    expect(select(), "initial signed TLS test door refused");
    unsigned attempts = 0U;
    std::vector<devour::app::ConfiguredClientApiDoorPosition> visited{position};
    const auto fetch = [&] {
        ++attempts;
        return api.fetchProfile({.requestId = std::string(RequestId)}, DeviceId, bytes(AccessToken), proof(), {});
    };
    bool signedTlsRefused = false;
    const auto nextDoor = [&] {
        return devour::app::advanceConfiguredClientApiDoor(position, policy.config->apiEndpoints.size(),
            signedTlsRefused ? 0U : restoredHints.origins.size(), [&](const auto next) {
                if (std::ranges::any_of(visited, [=](const auto previous) {
                    return next.signedPolicy == previous.signedPolicy && next.index == previous.index;
                })) return false;
                visited.push_back(next);
                position = next;
                return select();
            });
    };
    const auto replaySafeFailure = [&](const auto& result) {
        signedTlsRefused |= position.signedPolicy && result.error == ClientApiError::TlsIntercepted;
        return devour::app::configuredClientApiDoorRetryAllowed(result.error, true);
    };
    const auto refused = devour::app::retryConfiguredClientApiDoors(
        policy.config->apiEndpoints.size() + restoredHints.origins.size(), fetch, replaySafeFailure, nextDoor);
    expect(refused.error == ClientApiError::TlsIntercepted && attempts == 2U && position.signedPolicy && position.index == 1U &&
        keyDoor.requestCount() == 0U && refusedOne.requestCount() == 0U && refusedTwo.requestCount() == 0U,
        "signed failure did not stay within separately pinned doors: error=" +
            std::to_string(static_cast<unsigned>(refused.error)) + " attempts=" + std::to_string(attempts) +
            " signed=" + std::to_string(position.signedPolicy) + " index=" + std::to_string(position.index) +
            " key_requests=" + std::to_string(keyDoor.requestCount()) +
            " refused_one_requests=" + std::to_string(refusedOne.requestCount()) +
            " refused_two_requests=" + std::to_string(refusedTwo.requestCount()));

    const auto resetSignedWalk = [&] {
        position = {true, 0U};
        attempts = 0U;
        signedTlsRefused = false;
        visited.assign(1U, position);
        expect(select(), "unreachable signed TLS test door refused its origin");
    };
    refusedTwo.close();
    resetSignedWalk();
    const auto mixed = devour::app::retryConfiguredClientApiDoors(
        policy.config->apiEndpoints.size() + restoredHints.origins.size(), fetch, replaySafeFailure, nextDoor);
    expect(!mixed.succeeded() && attempts == 2U && position.signedPolicy && keyDoor.requestCount() == 0U,
        "an unreachable signed door after a pin refusal authorized bootstrap hints");

    // Both signed transports are now genuinely unreachable. That remains an
    // availability failure and admits the pre-existing trusted key fallback.
    refusedOne.close();
    resetSignedWalk();
    const auto fetched = devour::app::retryConfiguredClientApiDoors(
        policy.config->apiEndpoints.size() + restoredHints.origins.size(), fetch, replaySafeFailure, nextDoor);
    expect(fetched.succeeded() && attempts == 3U && !position.signedPolicy && keyDoor.requestCount() == 1U &&
        refusedOne.requestCount() == 0U && refusedTwo.requestCount() == 0U,
        "unreachable signed transports did not reach the old key door with independent trust, or leaked credentials: error=" +
            std::to_string(static_cast<unsigned>(fetched.error)) + " attempts=" + std::to_string(attempts) +
            " signed=" + std::to_string(position.signedPolicy) + " index=" + std::to_string(position.index) +
            " key_requests=" + std::to_string(keyDoor.requestCount()) +
            " refused_one_requests=" + std::to_string(refusedOne.requestCount()) +
            " refused_two_requests=" + std::to_string(refusedTwo.requestCount()));
    expect(api.fetchCatalog({.requestId = std::string(RequestId)}).succeeded() && keyDoor.requestCount() == 2U,
        "catalog could not reach the same authenticated fallback after profile refresh");
    expect(io.writes == writesBeforeRead && native.mutations == 0U && upgradedCredentials.load().loaded(),
        "API refresh changed the activated identity or machine protection");
}
#endif

void discoveryWithoutAnOriginNeverSendsARequest()
{
    LoopbackHttpServer server;
    QtNetworkClientApi api({.allowInsecureLoopbackForTests = true});
    const ClientRequestContext context{.requestId = std::string(RequestId)};
    const auto token = bytes(AccessToken);
    expect(api.fetchCatalog(context).error == ClientApiError::TransportFailure &&
        api.fetchSignedResource(context, ClientSignedResource::ClientConfig,
            DeviceId, token, proof(), {}).error == ClientApiError::TransportFailure &&
        server.requests().empty(), "undiscovered API attempted HTTP or accepted a request");
    expect(!api.setOrigin("https://origin.invalid/path") &&
        api.fetchCatalog(context).error == ClientApiError::TransportFailure,
        "invalid discovery value enabled HTTP");
    expect(api.setOrigin(server.baseUrl()), "checked runtime origin was refused");
    server.enqueue(jsonResponse(200, "OK", challengeJson()));
    expect(api.createEnrollmentChallenge(mutationContext(),
        challengeRequest(bytes(EnrollmentCode))).succeeded() && server.requests().size() == 1U,
        "runtime origin did not enable the normal enrollment transport");
    expect(api.setOrigin({}) &&
        api.fetchSignedResource(context, ClientSignedResource::ClientConfig,
            DeviceId, token, proof(), {}).error == ClientApiError::TransportFailure &&
        server.requests().size() == 1U,
        "clearing a discovery source retained a stale origin");
}

void diagnosticsRoutePinAndRedirectFailuresDoNotResendCredentials()
{
    const auto fixture = diagnosticsFixture();
    const auto token = bytes(AccessToken);
    const ClientRequestContext context{.requestId = std::string(RequestId),
        .idempotencyKey = fixture.idempotencyKey};
    LoopbackHttpServer direct;
    auto client = makeClient(direct);
    const auto submit = [&] { return client.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body); };
    expect(client.setTunnelRoute(true) && submit().error == ClientApiError::TransportFailure &&
        direct.requests().empty(), "diagnostics required missing route leaked credentials to direct origin");
    devour::agent::LocalAgentTunnelRoute invalid;
    expect(!client.setTunnelRoute(true, invalid) && submit().error == ClientApiError::TransportFailure &&
        direct.requests().empty(), "invalid diagnostics route removed the fail-closed requirement");
    expect(client.setTunnelRoute(false), "explicit diagnostics direct policy reset failed");
    LoopbackHttpServer redirected;
    direct.enqueue({.status = 307, .reason = "Temporary Redirect",
        .headers = {{"Location", redirected.baseUrl() + "/v1/diagnostics"}}});
    expect(submit().error == ClientApiError::InvalidResponse && direct.requests().size() == 1U &&
        redirected.requests().empty(), "diagnostics replayed its authenticated POST after a redirect");
    expectDiagnosticsRequest(direct.requests().back(), fixture);

    expect(QSslSocket::supportsSsl(), "TLS backend unavailable for diagnostics SPKI fixture");
    EphemeralTlsIdentity expected;
    EphemeralTlsIdentity different;
    LoopbackTlsHttpServer unpinned(different.certificate(), different.privateKey());
    LoopbackTlsHttpServer pinned(expected.certificate(), expected.privateKey());
    QtNetworkClientApi tls({.baseUrl = "https://compiled.invalid",
        .requestDeadline = std::chrono::seconds(3)});
    expect(tls.setSignedOrigin(unpinned.baseUrl(), expected.pin()) &&
        tls.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::TlsIntercepted && unpinned.requestCount() == 0U,
        "diagnostics sent credentials before authenticating the signed origin SPKI");
    expect(tls.setSignedOrigin(pinned.baseUrl(), expected.pin()) &&
        tls.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::InvalidResponse && pinned.requestCount() == 1U,
        "pinned diagnostics transport failed before HTTP or accepted the fixture's wrong 200 status");
    expect(tls.setTunnelRoute(true) &&
        tls.submitDiagnostics(context, fixture.deviceId, token, proof(), fixture.body).error ==
        ClientApiError::TransportFailure && pinned.requestCount() == 1U,
        "prior pinned request bypassed the new diagnostics tunnel requirement");
}

void enrollmentOperationHasOneDeadlineAndCanBeCancelled()
{
    LoopbackHttpServer server;
    auto client = makeClient(server, std::chrono::seconds(2));
    const auto context = mutationContext();
    std::stop_source stopped;
    stopped.request_stop();
    client.setOperationControl({.stopToken = stopped.get_token()});
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::Cancelled &&
        server.requests().empty(), "cancelled enrollment operation sent a proof");

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
    client.setOperationControl({.deadline = deadline});
    server.enqueue({.holdOpen = true});
    const auto deadlineError = client.completeEnrollment(context, ChallengeId, proof()).error;
    const auto finished = std::chrono::steady_clock::now();
    const auto delta = finished - deadline;
    // Allow a few milliseconds for the Windows Qt timer and steady_clock to
    // disagree on the boundary of this 100 ms wait.
    expect(deadlineError == ClientApiError::RequestTimeout && delta >= -std::chrono::milliseconds(5) &&
        delta < std::chrono::milliseconds(400),
        "completion aborted before the absolute deadline or ignored it in favor of its independent 30s budget; error=" +
            std::string(devour::client::clientApiErrorCode(deadlineError)) + "; delta_us=" +
            std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(delta).count()));
    std::this_thread::sleep_until(deadline);
    const auto count = server.requests().size();
    expect(client.fetchCatalog({.requestId = std::string(RequestId)}).error == ClientApiError::RequestTimeout &&
        server.requests().size() == count, "next enrollment stage restarted the operation deadline");
    // The timed-out request can leave an unused response in the first server
    // under load. Give the retry an independent response queue.
    LoopbackHttpServer retryServer;
    expect(client.setOrigin(retryServer.baseUrl()), "retry fixture origin was refused");
    client.setOperationControl({});
    retryServer.enqueue(jsonResponse(503, "Unavailable", problemJson(503, "recovery_required"),
        "application/problem+json"));
    expect(client.completeEnrollment(context, ChallengeId, proof()).error == ClientApiError::ProvisioningFailed &&
        retryServer.requests().size() == 1U,
        "clearing operation scope did not permit a later user retry");
}

void entryControlDiscoveryIsStrictAndPicksTheTunnelsOwnEntry()
{
    const QByteArray wire = R"({"schema":1,"port":8461,"entries":[)"
        R"({"entry":"enx1","addresses":["10.9.0.1","10.9.1.1"]},)"
        R"({"entry":"emx","addresses":["10.17.0.1","10.9.1.1"]}]})";
    const auto discovery = devour::client::parseEntryControlDiscovery(wire);
    expect(discovery && discovery->available && discovery->port == 8461U &&
            discovery->entries.size() == 2U, "valid entry control discovery was refused");
    const auto again = devour::client::parseEntryControlDiscovery(
        devour::client::serializeEntryControlDiscovery(*discovery));
    expect(again && again->entries.size() == 2U && again->entries[1].addresses[0] == "10.17.0.1",
        "entry control discovery did not survive its cache round trip");

    // WireGuard on ENX-1: only that entry's gateway, never one another
    // entry's tunnel could only time out on.
    const auto wireguard = devour::client::entryControlAddressesFor(*discovery, {"10.9.0.37"});
    expect(wireguard == std::vector<std::string>{"10.9.0.1"}, "WireGuard picked a foreign gateway");
    // AmneziaWG gateways coincide across entries: the tunnel decides which
    // entry answers, so the address is used once.
    const auto amnezia = devour::client::entryControlAddressesFor(*discovery, {"10.9.1.12"});
    expect(amnezia == std::vector<std::string>{"10.9.1.1"}, "AmneziaWG gateway was not deduplicated");
    expect(devour::client::entryControlAddressesFor(*discovery, {"192.168.1.5"}).empty(),
        "a tunnel outside every advertised network still got a gateway");
    expect(devour::client::entryControlAddressesFor(*discovery, {"10.9.0.1"}).empty(),
        "the gateway itself was taken for a client address");

    for (const QByteArray bad : {
             QByteArray(R"({"schema":2,"port":8461,"entries":[]})"),
             QByteArray(R"({"schema":1,"port":80,"entries":[]})"),
             QByteArray(R"({"schema":1,"port":8461,"entries":[{"entry":"enx1","addresses":["8.8.8.8"]}]})"),
             QByteArray(R"({"schema":1,"port":8461,"entries":[{"entry":"enx1","addresses":["127.0.0.1"]}]})"),
             QByteArray(R"({"schema":1,"port":8461,"entries":[{"entry":"ENX1","addresses":["10.9.0.1"]}]})"),
             QByteArray(R"({"schema":1,"port":8461,"entries":[{"entry":"enx1","addresses":[]}]})"),
             QByteArray(R"({"schema":1,"port":8461,"entries":[],"extra":1})"),
             QByteArray(R"({"schema":1,"port":8461,"port":8462,"entries":[]})"),
         }) {
        expect(!devour::client::parseEntryControlDiscovery(bad), "malformed discovery accepted: " + bad.toStdString());
    }
}

} // namespace

int main(int argc, char* argv[])
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    QCoreApplication application(argc, argv);
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"entry control discovery strict and own-entry gateway", entryControlDiscoveryIsStrictAndPicksTheTunnelsOwnEntry},
            {"location switch bounded polling and server reason", exitSwitchPollsBeyondThirtyRepliesAndKeepsServerReason},
            {"local networks device auth, action wire and capability",localNetworksUseDeviceProofAndExactActionPaths},
            {"pre-TLS timeout rotates but authenticated timeout stays ambiguous", tlsPreDeliveryTimeoutCanRotateButAuthenticatedTimeoutCannot},
            {"replay-safe reads rotate real TLS doors within one deadline", replaySafeReadsRotateRealTlsDoorsWithinOneDeadline},
            {"rejected TLS door rotates to an independent pin", rejectedTlsDoorCanTryAnIndependentlyPinnedOrigin},
            {"permanent provisioning reasons and recovery retry delay", provisioningReasonsAndRecoveryDelayRemainDistinctAndBound},
            {"authenticated Date yields receipt-relative session lease", authenticatedDateSuppliesAReceiptRelativeSessionLease},
            {"enrollment operation deadline and cancellation", enrollmentOperationHasOneDeadlineAndCanBeCancelled},
            {"Android enrollment and pairing platform contract", androidEnrollmentAndPairingUseExactPlatformOnWire},
            {"additive response fields and typed service refusals", additiveResponseFieldsKeepKnownContractsAndTypedRefusals},
            {"independent health probe preserves the operation budget", independentHealthProbeSharesTheOriginalBudget},
            {"no origin before key or signed discovery", discoveryWithoutAnOriginNeverSendsARequest},
            {"diagnostics Created golden and exact authenticated request", diagnosticsCreatedReceiptPreservesGoldenAndExactRequest},
            {"diagnostics ambiguous UDP outcomes never replay over HTTPS", diagnosticsAmbiguousUdpOutcomesNeverReplayOverHttps},
            {"diagnostics privacy and canonical pre-I/O validation", diagnosticsValidationRejectsPrivateAndNonCanonicalPackagesBeforeIo},
            {"diagnostics strict statuses problems and response bounds", diagnosticsStatusesErrorsAndResponseBoundsAreStrict},
            {"diagnostics cancellation and original absolute deadline", diagnosticsCancellationUsesTheOriginalAbsoluteDeadline},
            {"diagnostics route pin and redirect failure containment", diagnosticsRoutePinAndRedirectFailuresDoNotResendCredentials},
            {"signed subscription golden and schema-2 negotiation", signedSubscriptionGoldenUsesSchemaTwoNegotiation},
            {"signed subscription capability and explicit legacy separation", signedSubscriptionCapabilityAndErrorsNeverFallBackImplicitly},
            {"signed subscription strict conditional ETag binding", signedSubscriptionConditionalResponsesBindTheRequestedEtag},
            {"legacy subscription traffic and exact parser compatibility", legacySubscriptionTrafficAndExactParserRemainCompatible},
            {"server descriptions version and locations ETag", serverDescriptionsUseCurrentVersionAndCanonicalLocationsEtag},
            {"optional exit ping target and version header", optionalExitPingHostUsesCurrentVersion},
            {"exact exit protocols require schema 4", exactExitProtocolsRequireSchemaFour},
            {"exit labels count Unicode code points", exitLabelsCountUnicodeCodePoints},
            {"exit ping must come from an eligible entry", exitPingMustComeFromAnEligibleEntry},
            {"signed metadata resource wire and validators", signedMetadataUsesBoundedAuthenticatedResources},
            {"signed metadata resource-specific response limits", signedMetadataResponseLimitsAreResourceSpecific},
            {"SPKI authentication before credentials and key rotation", signedOriginsAuthenticateBeforeCredentials},
            {"health probe authenticates before HTTP without catalog", healthProbeAuthenticatesBeforeHttpAndDoesNotNeedCatalog},
            {"unavailable QUIC uses independently authenticated SPKI TCP", unavailableQuicFallsBackOnlyToAnAuthenticatedSpki},
            {"ambiguous UDP waits and safe TCP fallback refreshes DPoP", lostAuthenticatedUdpResponseUsesFreshProofOnHttps},
            {"local helper abort retains numeric exit cause without false timeout", localHelperAbortHasNumericExitDiagnosticsAndNoFalseTimeout},
            {"plain proxy 5xx and 429 remain retryable", proxyAvailabilityErrorsDoNotRequireApplicationProblemBodies},
            {"Retry-After HTTP-date and invalid optional metadata", retryAfterHttpDatesAndInvalidOptionalMetadataPreserveResponses},
#ifdef _WIN32
            {"location switch synthetic UDP helper exchange limit", exitSwitchFitsTheUdpHelperExchangeBudget},
            {"short health probe leaves UDP available for activation", shortHealthProbeLeavesUdpAvailableForActivation},
            {"slow UDP health probe leaves time for authenticated TCP", slowUdpHealthProbeLeavesTimeForAuthenticatedTcp},
            {"activated .73 cache upgrade and key-door TLS fallback", activated073CacheUpgradeReachesApiAndKeyFallbackWithoutNetworkMutation},
#endif
            {
                "all operations use wire contract",
                allOperationsUseTheWireContract,
            },
            {
                "strict problem response mapping",
                problemResponsesMapOnlyAfterStrictValidation,
            },
            {"pending operation retries same wire tuple with fresh proof", pendingOperationsRetryTheSameWireTupleWithFreshProof},
            {"known service refusals stay typed without replaying succeeded operations", knownServiceRefusalsStayTypedAndDoNotReplaySucceededOperations},
            {"recovery retries are bounded and preserve server delay", recoveryRetriesAreBoundedAndExposeTheServerDelay},
            {"pending retry deadline cancellation and binding", pendingRetryHonorsOriginalDeadlineCancellationAndStrictBinding},
            {"transient challenge retries fresh owner proof with bound", transientChallengeRetryIsBoundedAndUsesFreshOwnerProof},
            {
                "redirect bounds timeout strict JSON",
                redirectsBoundsTimeoutAndStrictJsonFailClosed,
            },
            {
                "cookies and insecure config contained",
                cookiesAndInsecureConfigurationAreContained,
            },
            {"required route has no direct fallback", requiredRouteNeverFallsBackToDirectHttp},
            {"bound responses require unambiguous framing", boundResponsesRequireUnambiguousFraming},
            {"API diagnostics are complete numeric and redacted", apiDiagnosticsAreCompleteNumericAndRedacted},
#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
            {"direct large body slow reader control", directLargeBodySlowReaderControl},
            {"bound proxy DNS and HTTP", boundProxyKeepsQtHttpAndRejectsDnsConfusion},
            {"bound proxy backup DNS after silence or refusal", boundProxyUsesBackupDnsAfterSilenceOrRefusal},
            {"bound proxy remaining IPs and original deadline", boundProxyTriesRemainingAddressesAndSharesTheDeadline},
            {"bound proxy dual-family candidates before reachable IPv4", boundProxyTriesBothFamiliesBeforeTheWorkingIpv4Address},
            {"bound proxy authentication origin and interface", proxyAuthenticationOriginAndMissingInterfaceFailClosed},
#endif
        };

    const auto arguments = application.arguments();
    const auto filterIndex = arguments.indexOf(QStringLiteral("--case-filter"));
    const auto filter = filterIndex >= 0 && filterIndex + 1 < arguments.size()
        ? arguments[filterIndex + 1] : qEnvironmentVariable("DEVOUR_TEST_CASE_FILTER");
    const auto filters = filter.split(QLatin1Char('|'), Qt::SkipEmptyParts);
    std::size_t passed = 0, selected = 0;
    for (const auto& [name, test] : tests) {
        if (!filter.isEmpty() && !std::ranges::any_of(filters, [&](const auto& part) {
            return QString::fromStdString(name).contains(part, Qt::CaseInsensitive); })) continue;
        ++selected;
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << selected
              << " tests passed\n";
    return selected > 0 && passed == selected ? 0 : 1;
}
