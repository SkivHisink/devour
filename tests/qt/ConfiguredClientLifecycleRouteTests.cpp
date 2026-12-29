#include "app/ConfiguredClientLifecycleRuntime.h"
#include "app/ResponsiveTunnelAgent.h"
#include "client/QtNetworkClientApi.h"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include "agent/windows/WindowsPrivateReceipt.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"
#include "client/WindowsDpapiPendingEnrollmentStore.h"
#endif
#include "client/AccessKey.h"
#include "client/EnrollmentLifecycle.h"
#include "client/DeviceCredentialRecordCodec.h"
#include "client/PendingEnrollmentRecordCodec.h"
#include "profile/ManifestCache.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QSslKey>
#include <QSslSocket>
#include <QTcpServer>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include "profile/StorageSupport.h"

#include <array>
#include <algorithm>
#include <functional>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::app::ConfiguredClientApiRoute;
using devour::app::captureClientApiTunnelRoute;
using devour::app::isConfirmedDisconnectedApiState;

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

void failedRoomReadKeepsTheCompleteRosterWithoutReplayingMutation()
{
    using namespace devour::client;
    devour::app::ConfiguredLocalNetworksRoster runtime;
    const std::string audience="11111111-1111-4111-8111-111111111111";
    LocalNetworks complete{.available=true,.networks={
        {.id="22222222-2222-4222-8222-222222222222",.name="Room A",.entryCode="entry-a"},
        {.id="33333333-3333-4333-8333-333333333333",.name="Room B",.entryCode="entry-b"}},
        .invite="transient-first-invite"};
    const auto initial=runtime.execute({.audience=audience},[&](const auto&) {
        return ClientApiResult<LocalNetworks>{.value=complete};
    });
    expect(initial.succeeded() && initial.value->networks.size()==2U,"complete fixture roster was not accepted");
    unsigned mutations=0U,reads=0U;
    const auto result=runtime.execute({.action=LocalNetworkAction::Rename,.audience=audience,
        .networkId=complete.networks[0].id,.name="Renamed"},[&](const auto& command) {
        if (command.action==LocalNetworkAction::Refresh) {
            ++reads;
            expect(command.audience==audience && command.idempotencyKey.empty(),"follow-up GET escaped audience or reused POST key");
            return ClientApiResult<LocalNetworks>{.error=ClientApiError::ServerUnavailable,.retryAfter=std::chrono::seconds(17)};
        }
        ++mutations;
        auto partial=complete;
        partial.networks.resize(1U);partial.networks[0].name="Renamed";partial.invite="transient-mutation-invite";
        return ClientApiResult<LocalNetworks>{.value=std::move(partial)};
    });
    expect(mutations==1U && reads==1U,"failed GET replayed an already applied room mutation");
    expect(!result.succeeded() && result.error==ClientApiError::ServerUnavailable &&
        result.retryAfter==std::chrono::seconds(17) && result.value && result.value->refreshRequired &&
        result.value->networks==complete.networks && result.value->invite.empty(),
        "failed GET hid another entry or advertised the partial mutation response as complete");
    const auto stillStale=runtime.execute({.audience=audience},[](const auto&) {
        return ClientApiResult<LocalNetworks>{.error=ClientApiError::TransportFailure};
    });
    expect(stillStale.value && stillStale.value->refreshRequired && stillStale.value->networks==complete.networks,
        "another failed read silently cleared unresolved room revalidation");
    complete.networks[0].name="Renamed";complete.invite.clear();
    const auto recovered=runtime.execute({.audience=audience},[&](const auto&) {
        return ClientApiResult<LocalNetworks>{.value=complete};
    });
    expect(recovered.succeeded() && !recovered.value->refreshRequired && recovered.value->networks==complete.networks,
        "complete GET did not clear stale roster state");
    const auto otherAudience=runtime.execute({.action=LocalNetworkAction::Close,
        .audience="44444444-4444-4444-8444-444444444444",.networkId=complete.networks[0].id},[](const auto& command) {
        if (command.action==LocalNetworkAction::Refresh)
            return ClientApiResult<LocalNetworks>{.error=ClientApiError::TransportFailure};
        return ClientApiResult<LocalNetworks>{.value=LocalNetworks{.available=true}};
    });
    expect(otherAudience.value && otherAudience.value->refreshRequired && otherAudience.value->networks.empty() &&
        otherAudience.value->invite.empty(),"stale roster cache leaked across device audiences");
}

void completeRoomReadOwnsTheListAndInviteIsNeverCached()
{
    using namespace devour::client;
    devour::app::ConfiguredLocalNetworksRoster runtime;
    const LocalNetworkCommand mutation{.action=LocalNetworkAction::RotateInvite,.audience="device-a"};
    const auto result=runtime.execute(mutation,[](const auto& command) {
        return ClientApiResult<LocalNetworks>{.value=LocalNetworks{.available=true,
            .networks=command.action==LocalNetworkAction::Refresh ? std::vector<LocalNetwork>{{.id="a"},{.id="b"}} :
                std::vector<LocalNetwork>{{.id="a"}},
            .invite=command.action==LocalNetworkAction::Refresh ? "" : "new-invite"}};
    });
    expect(result.succeeded() && result.value->networks.size()==2U && result.value->invite=="new-invite" &&
        !result.value->refreshRequired,"successful follow-up did not use complete GET plus transient invitation");
    const auto failed=runtime.execute(mutation,[](const auto& command) {
        if (command.action==LocalNetworkAction::Refresh)
            return ClientApiResult<LocalNetworks>{.error=ClientApiError::Cancelled};
        return ClientApiResult<LocalNetworks>{.value=LocalNetworks{.available=true,.invite="lost-invite"}};
    });
    expect(failed.value && failed.value->networks.size()==2U && failed.value->invite.empty() &&
        failed.error==ClientApiError::Cancelled && failed.value->refreshRequired,
        "stale fallback retained an invitation or lost the complete list");
    unsigned calls=0U;
    const auto refused=runtime.execute({.action=LocalNetworkAction::Create,.audience="other-device"},[&](const auto&) {
        ++calls;return ClientApiResult<LocalNetworks>{.error=ClientApiError::LocalNetworkOwnedRoomLimit};
    });
    expect(calls==1U && !refused.value && refused.error==ClientApiError::LocalNetworkOwnedRoomLimit,
        "refused mutation triggered a follow-up or inherited another audience's roster");
}

#ifdef _WIN32
QString canonicalRoutingFixtureTemplate()
{
    static const auto temporary = devour::agent::resolveWindowsKnownFolderStorageRoot(
        std::filesystem::temp_directory_path().lexically_normal().make_preferred());
    expect(temporary.held != nullptr, "cannot resolve isolated routing fixture parent: reason=" +
        std::to_string(temporary.refusalReason) + " native=" + std::to_string(temporary.nativeError));
    return QString::fromStdWString((temporary.path / "devour-key-routing-XXXXXX").wstring());
}
#endif

void operatorCountryProbeKeepsTheAuthorizedTcpPinRepresentation()
{
    using namespace devour::app;
    const std::string digest = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const std::string leaf(64U, 'a');
    const auto endpoint = configuredOperatorEgressProbe("https://203.0.113.10:8443", leaf, configuredClientApiSpkiPin(digest));
    expect(endpoint && endpoint->origin == "https://203.0.113.10:8443" && endpoint->spkiSha256 == digest && endpoint->leafSha256.empty(),
        "TCP operator probe lost its exact SPKI anchor or incorrectly required the separate HTTP/3 leaf");
    const auto leafEndpoint = configuredOperatorEgressProbe("https://api.example", leaf, {});
    expect(leafEndpoint && leafEndpoint->leafSha256 == leaf && leafEndpoint->spkiSha256.empty(),
        "operator leaf-only origin lost its exact trust anchor");
    const auto caEndpoint = configuredOperatorEgressProbe("https://api.example", {}, {});
    expect(caEndpoint && caEndpoint->spkiSha256.empty() && caEndpoint->leafSha256.empty(), "CA origin invented a pin");
    for (const auto pin : {std::string("sha256/invalid"), std::string("sha256/"), digest,
             std::string("sha256/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")})
        expect(!configuredOperatorEgressProbe("https://api.example", leaf, pin), "invalid explicit TCP pin downgraded probe trust");
    expect(!configuredOperatorEgressProbe("https://user@api.example", leaf, {}), "operator probe accepted credentials in origin");
}

void bootstrapSpkiHexIsConvertedBeforeTransportComposition()
{
    using devour::app::configuredClientApiSpkiPin;
    const auto pin = configuredClientApiSpkiPin(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    expect(pin == "sha256/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "canonical bootstrap digest hex was not converted to the transport SPKI representation");
    devour::client::QtNetworkClientApi actualTransport({
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .trustMode = devour::client::ClientApiTrustMode::LeafSha256,
        .leafCertificateSha256 = std::string(64U, 'a'), .tcpFallbackSpkiSha256 = pin});
    (void)actualTransport;
    expect(configuredClientApiSpkiPin({}).empty(), "unconfigured bootstrap SPKI invented a trust pin");
    for (const auto malformed : {std::string(63U, 'a'), std::string(65U, 'a'), std::string(64U, 'g'),
             std::string(64U, 'A'), pin}) {
        bool refused = false;
        try { (void)configuredClientApiSpkiPin(malformed); }
        catch (const std::invalid_argument&) { refused = true; }
        expect(refused, "noncanonical bootstrap SPKI digest was silently accepted");
    }
}

void authenticatedPendingOriginDoesNotDependOnBootstrapHints()
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalRoutingFixtureTemplate());
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "cannot create isolated pending origin fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    expect(devour::app::loadClientBootstrapOrigins(root).origins.empty(), "missing-cache fixture unexpectedly had origins");
    devour::client::QtNetworkClientApi transport({
        .transportMode = devour::client::ClientApiTransportMode::Http3Udp,
        .trustMode = devour::client::ClientApiTrustMode::LeafSha256,
        .leafCertificateSha256 = std::string(64U, 'a')});
    const std::string protectedOrigin = "https://198.51.100.1:8443";
    auto identity = devour::client::generateDeviceIdentity();
    expect(identity.generated(), "cannot create synthetic protected pending identity");
    devour::client::PendingEnrollmentLoad pending{.pending = devour::client::PendingEnrollmentCompletion{
        .identity = std::move(*identity.identity),
        .idempotencyKey = "22222222-2222-4222-8222-222222222222",
        .challengeId = "11111111-1111-4111-8111-111111111111",
        .challengeNonce = "synthetic_nonce", .retryUntilUnixSeconds = 1'900'000'000,
        .apiOrigin = protectedOrigin}};
    const auto restored = devour::app::pendingEnrollmentBootstrapOrigins(pending, {});
    expect(restored.origins == std::vector<std::string>{protectedOrigin} && restored.selectedIndex == 0U &&
        transport.setOrigin(restored.origins.front()),
        "protected canonical origin could not restore the actual transport without a cache");
    const auto retained = devour::app::pendingEnrollmentBootstrapOrigins(pending,
        {.origins = {"https://192.0.2.2:443", protectedOrigin}});
    expect(retained.origins.size() == 2U && retained.selectedIndex == 1U,
        "restored pending origin did not retain available fallback doors");
    pending.error = devour::client::PendingEnrollmentStoreError::UnprotectFailure;
    expect(devour::app::pendingEnrollmentBootstrapOrigins(pending, {}).origins.empty(),
        "unauthenticated pending origin became recovery authority");
    for (const auto invalid : {"http://198.51.100.1:8443", "https://name@198.51.100.1:8443",
             "https://198.51.100.1:8443/path", "https://198.51.100.1:8443?query", "https://198.51.100.1:8443#fragment",
             "https://@198.51.100.1:8443", "https://198.51.100.1:0", "https://198.51.100.1:65536", "https://198.51.100.1:08443", "https://"}) {
        expect(!devour::app::validPendingClientApiOrigin(invalid), "noncanonical pending origin was admitted");
    }
}

LocalAgentSessionSelection selection()
{
    return {.profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 43U,
        .candidateId = "33333333-3333-4333-8333-333333333333"};
}

LocalAgentTunnelRoute route()
{
    return {.selection = selection(), .interfaceId = 7U,
        .sourceAddresses = {"10.7.0.2", "fd00::2"}, .dnsServers = {"10.7.0.1", "fd00::1"}};
}

class FakeAgent final : public ILocalAgentClient {
public:
    LocalAgentCapabilities capabilities() override { return {}; }
    LocalAgentResult stageProfile(StageProfileRequest) override { return {.error = LocalAgentError::Unavailable}; }
    LocalAgentSessionResult sessionStatus() override
    {
        ++statusCalls;
        if (afterStatus) afterStatus();
        if (throwStatus) throw std::runtime_error("synthetic unavailable status");
        return status;
    }
    LocalAgentTunnelRouteResult tunnelRoute() override
    {
        ++routeCalls;
        if (afterRoute) afterRoute();
        if (throwRoute) throw std::runtime_error("synthetic unavailable route");
        return observedRoute;
    }

    LocalAgentSessionResult status;
    LocalAgentTunnelRouteResult observedRoute{.route = route()};
    unsigned statusCalls{0U};
    unsigned routeCalls{0U};
    bool throwStatus{false};
    bool throwRoute{false};
    std::function<void()> afterRoute;
    std::function<void()> afterStatus;
};

void firstNativeProofDefersOptionalRouteWithoutDirectFallback()
{
    devour::app::ClientLifecycleController controller;
    FakeAgent agent;
    agent.status = {.state = LocalAgentConnectionState::Connected, .selection = selection()};
    controller.setConnectionProofPending(true);
    const auto deferred = captureClientApiTunnelRoute(agent);
    expect(!deferred.available && deferred.required && !deferred.route &&
        agent.statusCalls == 0U && agent.routeCalls == 0U,
        "optional API route IPC ran ahead of first native proof or selected direct fallback");
    controller.setConnectionProofPending(false);
    const auto resumed = captureClientApiTunnelRoute(agent);
    expect(resumed.available && resumed.required && resumed.route &&
        agent.statusCalls == 1U && agent.routeCalls == 1U,
        "proof completion did not resume fresh exact route capture");
}

void primaryAdmissionDuringRouteCaptureStopsTheNextPipeRead()
{
    devour::app::ClientLifecycleController controller;
    FakeAgent agent;
    agent.status = {.state = LocalAgentConnectionState::Connected, .selection = selection()};
    agent.afterStatus = [&] { controller.setConnectionProofPending(true); };
    const auto deferred = captureClientApiTunnelRoute(agent);
    expect(!deferred.available && deferred.required && agent.statusCalls == 1U && agent.routeCalls == 0U,
        "admission arriving during SessionStatus still queued GetTunnelRoute ahead of proof");
    controller.setConnectionProofPending(false);
    agent.afterStatus = {};
    agent.afterRoute = [&] { controller.setConnectionProofPending(true); };
    const auto raced = captureClientApiTunnelRoute(agent);
    expect(!raced.available && raced.required && !raced.route,
        "route captured across primary admission was published or downgraded direct");
}

void proofPriorityIsScopedAcrossControllersAndDestruction()
{
    expect(!devour::app::primaryProofHasPriority(), "previous controller leaked first-proof priority");
    devour::app::ClientLifecycleController first;
    first.setConnectionProofPending(true);
    {
        devour::app::ClientLifecycleController second;
        second.setConnectionProofPending(true);
        second.setConnectionProofPending(true);
        first.setConnectionProofPending(false);
        expect(devour::app::primaryProofHasPriority(), "one controller released another's proof admission");
    }
    expect(!devour::app::primaryProofHasPriority(), "destroyed controller retained optional API blockade");
}

// Every fake IPC costs the same 30ms. This measures the actual composition and
// trusted cached bootstrap, without depending on the installed agent or API.
struct StartupIpcCounts {
    unsigned calls{0U};
    unsigned capabilities{0U};
    unsigned diagnostics{0U};
    unsigned callsAtStage{0U};
    unsigned stages{0U};
    unsigned clockRefusals{0U};
    unsigned connects{0U};
    unsigned disconnects{0U};
    unsigned activeProcess{0U};
    std::vector<unsigned> terminatedProcesses;
    std::chrono::steady_clock::time_point stageTime;
    void request() { ++calls; std::this_thread::sleep_for(std::chrono::milliseconds(30)); }
};

class StartupAgent final : public ILocalAgentClient {
public:
    StartupAgent(std::shared_ptr<StartupIpcCounts> counts, AgentEncryptionIdentity identity,
        const unsigned process = 0U)
        : counts_(std::move(counts)), identity_(std::move(identity)), process_(process) {}
    LocalAgentCapabilities capabilities() override
    {
        counts_->request(); ++counts_->capabilities;
        if (!alive()) return {.admissionError = LocalAgentError::AuthenticationRequired};
        return {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"},
            .sessionCommandsAvailable = true, .healthCommandAvailable = true,
            .profileBootId = std::string(64U, 'a'), .profileBootElapsedMilliseconds = 10000U};
    }
    AgentEncryptionIdentityResult encryptionIdentity() override
    { counts_->request(); return alive() ? AgentEncryptionIdentityResult{.identity = identity_}
        : AgentEncryptionIdentityResult{.error = LocalAgentError::AuthenticationRequired}; }
    ConnectionDiagnosticCapabilities diagnosticCapabilities() override
    { counts_->request(); ++counts_->diagnostics; return {.available = true}; }
    LocalAgentResult stageProfile(StageProfileRequest request) override
    {
        ++counts_->stages;
        counts_->request(); counts_->callsAtStage = counts_->calls;
        if (!alive()) return {.error = LocalAgentError::AuthenticationRequired};
        counts_->stageTime = std::chrono::steady_clock::now();
        expect(request.candidates.size() == 2U && request.manifestVersion == 42U,
            "cached bootstrap changed the signed profile");
        return {.error = counts_->stages <= counts_->clockRefusals
            ? LocalAgentError::ClockUntrusted : LocalAgentError::None};
    }
    LocalAgentSessionResult connectSession(LocalAgentSessionSelection selection, std::string) override
    {
        counts_->request();
        if (!alive()) return {.error = LocalAgentError::AuthenticationRequired};
        ++counts_->connects; counts_->activeProcess = process_;
        return {.state = LocalAgentConnectionState::Connected, .selection = std::move(selection)};
    }
    LocalAgentSessionResult disconnectSession(std::string) override
    {
        counts_->request();
        if (!alive()) return {.error = LocalAgentError::AuthenticationRequired};
        ++counts_->disconnects; counts_->activeProcess = 0U;
        return {.state = LocalAgentConnectionState::Disconnected};
    }
private:
    [[nodiscard]] bool alive() const
    { return std::ranges::find(counts_->terminatedProcesses, process_) == counts_->terminatedProcesses.end(); }
    std::shared_ptr<StartupIpcCounts> counts_;
    AgentEncryptionIdentity identity_;
    unsigned process_{};
};

class StartupCredentials final : public devour::client::IDeviceCredentialStore {
public:
    StartupCredentials() = default;
    explicit StartupCredentials(const devour::client::EnrolledDeviceCredentials& value)
        : record_(devour::client::credential_record::serialize(value)) {}
    devour::client::DeviceCredentialLoad load() override
    { return record_.empty() ? devour::client::DeviceCredentialLoad{.error = devour::client::DeviceCredentialStoreError::NotFound}
        : devour::client::DeviceCredentialLoad{.credentials = devour::client::credential_record::parse(record_)}; }
    devour::client::DeviceCredentialStoreError save(const devour::client::EnrolledDeviceCredentials&) override
    { throw std::runtime_error("cached bootstrap attempted credential mutation"); }
    devour::client::DeviceCredentialClearDecision clearAuthorized(const devour::client::AuthorizedDeviceCredentialClear&) override
    { throw std::runtime_error("cached bootstrap attempted credential clearing"); }
private:
    std::vector<std::uint8_t> record_;
};

class StartupPending final : public devour::client::IPendingEnrollmentStore {
public:
    explicit StartupPending(const bool allowSave = false) : allowSave_(allowSave) {}
    devour::client::PendingEnrollmentLoad load() override
    { return record_.empty() ? devour::client::PendingEnrollmentLoad{.error = devour::client::PendingEnrollmentStoreError::NotFound}
        : devour::client::PendingEnrollmentLoad{.pending = devour::client::pending_enrollment_record::parse(record_)}; }
    devour::client::PendingEnrollmentStoreError save(const devour::client::PendingEnrollmentCompletion& pending) override
    {
        expect(allowSave_, "unexpected pending save");
        record_ = devour::client::pending_enrollment_record::serialize(pending);
        saves.emplace_back(pending.apiOrigin, pending.idempotencyKey);
        return devour::client::PendingEnrollmentStoreError::None;
    }
    devour::client::PendingEnrollmentClearDecision clear() override
    { throw std::runtime_error("unexpected pending clear"); }
    devour::client::PendingEnrollmentResetDecision resetAuthorized(const devour::client::AuthorizedPendingEnrollmentReset&) override
    { throw std::runtime_error("unexpected pending reset"); }

    std::vector<std::pair<std::string, std::string>> saves;

private:
    bool allowSave_;
    std::vector<std::uint8_t> record_;
};

class StartupJournal final : public devour::client::IClientControlOperationJournal {
public:
    devour::client::ClientControlOperationLoad load() override
    { return {.error = devour::client::ClientControlOperationJournalError::NotFound}; }
    devour::client::ClientControlOperationJournalError prepare(const devour::client::ClientControlOperationRecord&) override
    { throw std::runtime_error("unexpected journal prepare"); }
    devour::client::ClientControlOperationJournalError markRefreshApplied(std::string_view, const devour::client::SessionTokens&) override
    { throw std::runtime_error("unexpected journal refresh"); }
    devour::client::ClientControlOperationJournalError markMutationApplied(std::string_view, std::string_view) override
    { throw std::runtime_error("unexpected journal mutation"); }
    devour::client::ClientControlOperationJournalError clear(std::string_view) override
    { throw std::runtime_error("unexpected journal clear"); }
    devour::client::ClientControlOperationResetDecision resetAuthorized(const devour::client::AuthorizedClientControlOperationReset&) override
    { throw std::runtime_error("unexpected journal reset"); }
};

class StartupVersions final : public devour::profile::IManifestVersionStore, public devour::profile::IManifestVersionReset {
public:
    devour::profile::VersionDecision checkAndAdvance(const std::string_view id, const std::uint64_t version,
        const std::span<const std::uint8_t, 32> digest) override
    { return advance(id, version, 0U, digest); }
    devour::profile::VersionDecision checkAndAdvanceEpoch(const std::string_view id, const std::uint64_t version,
        const std::uint64_t epoch, const std::span<const std::uint8_t, 32> digest) override
    { expect(epoch == 7U, "cached profile epoch changed"); return advance(id, version, epoch, digest); }
    devour::profile::VersionResetDecision resetAuthorized(const devour::profile::AuthorizedManifestVersionReset&) override
    { throw std::runtime_error("unexpected version reset"); }
private:
    struct Record {
        std::uint64_t version;
        std::uint64_t epoch;
        std::array<std::uint8_t, 32> digest;
    };
    devour::profile::VersionDecision advance(const std::string_view id, const std::uint64_t version,
        const std::uint64_t epoch, const std::span<const std::uint8_t, 32> digest)
    {
        expect(version == 42U, "cached profile version changed");
        const auto found = records_.find(std::string(id));
        if (found != records_.end()) {
            if (version < found->second.version || epoch < found->second.epoch)
                return devour::profile::VersionDecision::Rollback;
            if (version == found->second.version)
                return epoch == found->second.epoch && std::ranges::equal(digest, found->second.digest)
                    ? devour::profile::VersionDecision::Idempotent : devour::profile::VersionDecision::Conflict;
        }
        Record record{.version = version, .epoch = epoch};
        std::ranges::copy(digest, record.digest.begin());
        records_.insert_or_assign(std::string(id), record);
        return devour::profile::VersionDecision::Advanced;
    }
    std::map<std::string, Record> records_;
};

class StartupSchedule final : public devour::client::ICatalogRefreshStateStore {
public:
    devour::client::CatalogRefreshStateLoad load() override { return {}; }
    devour::client::CatalogRefreshStateStoreError save(const devour::client::CatalogRefreshState&) override
    { throw std::runtime_error("unexpected schedule save"); }
};

struct ActivationDoorIdentity {
    QSslCertificate certificate;
    QSslKey privateKey;
    std::string pin;

    ActivationDoorIdentity()
    {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
            EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
        EVP_PKEY* generated = nullptr;
        expect(context && EVP_PKEY_keygen_init(context.get()) == 1 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), 2048) == 1 &&
            EVP_PKEY_keygen(context.get(), &generated) == 1, "activation TLS fixture key generation failed");
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(generated, EVP_PKEY_free);
        std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), BIO_free);
        expect(key && output && PEM_write_bio_PrivateKey(output.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "activation TLS fixture key setup failed");
        char* pem = nullptr;
        const auto size = BIO_get_mem_data(output.get(), &pem);
        privateKey = QSslKey(QByteArray(pem, static_cast<qsizetype>(size)), QSsl::Rsa);
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        expect(cert && X509_set_version(cert.get(), 2) == 1 &&
            ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1L) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) &&
            X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) &&
            X509_set_pubkey(cert.get(), key.get()) == 1, "activation TLS fixture certificate setup failed");
        auto* name = X509_get_subject_name(cert.get());
        expect(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0) == 1 &&
            X509_set_issuer_name(cert.get(), name) == 1 && X509_sign(cert.get(), key.get(), EVP_sha256()) > 0,
            "activation TLS fixture certificate signing failed");
        QByteArray encoded(i2d_X509(cert.get(), nullptr), '\0');
        auto* cursor = reinterpret_cast<unsigned char*>(encoded.data());
        expect(i2d_X509(cert.get(), &cursor) == encoded.size(), "activation TLS fixture certificate encoding failed");
        certificate = QSslCertificate(encoded, QSsl::Der);
        QByteArray spki(i2d_PUBKEY(key.get(), nullptr), '\0');
        cursor = reinterpret_cast<unsigned char*>(spki.data());
        expect(i2d_PUBKEY(key.get(), &cursor) == spki.size(), "activation TLS fixture pin encoding failed");
        pin = "sha256/" + QCryptographicHash::hash(spki, QCryptographicHash::Sha256).toBase64().toStdString();
    }
};

class ActivationTlsDoor final : public QTcpServer {
public:
    ActivationTlsDoor(const ActivationDoorIdentity& good, const ActivationDoorIdentity* replacement = nullptr,
        const bool issueChallenge = false)
        : good_(good), replacement_(replacement), issueChallenge_(issueChallenge)
    { expect(listen(QHostAddress::LocalHost, 0), "activation TLS fixture could not listen"); }

    std::vector<QByteArray> requests;
    unsigned wrongHandshakes{0U};

protected:
    void incomingConnection(const qintptr descriptor) override
    {
        const bool changed = replacement_ && requests.size() > (issueChallenge_ ? 1U : 0U);
        wrongHandshakes += changed ? 1U : 0U;
        const auto& identity = changed ? *replacement_ : good_;
        auto* socket = new QSslSocket(this);
        expect(socket->setSocketDescriptor(descriptor), "activation TLS fixture could not attach socket");
        socket->setLocalCertificate(identity.certificate);
        socket->setPrivateKey(identity.privateKey);
        socket->setPeerVerifyMode(QSslSocket::VerifyNone);
        QObject::connect(socket, &QSslSocket::readyRead, this, [this, socket] {
            const auto buffer = socket->peek(8192);
            const auto end = buffer.indexOf("\r\n\r\n");
            if (end < 0) return;
            qsizetype bodyLength = 0;
            for (const auto& header : buffer.left(end).split('\n')) {
                if (header.toLower().startsWith("content-length:")) bodyLength = header.mid(15).trimmed().toLongLong();
            }
            if (buffer.size() < end + 4 + bodyLength) return;
            const auto request = socket->read(end + 4 + bodyLength);
            requests.push_back(request.left(request.indexOf("\r\n")));
            QByteArray body = "{}";
            if (issueChallenge_ && requests.back().startsWith("POST /v1/enrollment/challenge ")) {
                const auto now = QDateTime::currentDateTimeUtc();
                body = QJsonDocument(QJsonObject{{"challenge_id", "33333333-3333-4333-8333-333333333333"},
                    {"nonce", "fixture_enrollment_nonce_1234"}, {"server_time", now.toString(Qt::ISODate)},
                    {"expires_at", now.addSecs(120).toString(Qt::ISODate)}}).toJson(QJsonDocument::Compact);
            }
            socket->write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: " +
                QByteArray::number(body.size()) + "\r\n\r\n" + body);
            socket->disconnectFromHost();
        });
        QObject::connect(socket, &QSslSocket::disconnected, socket, &QObject::deleteLater);
        socket->startServerEncryption();
    }

private:
    const ActivationDoorIdentity& good_;
    const ActivationDoorIdentity* replacement_;
    bool issueChallenge_;
};

void activationRotatesAfterItsHealthProbePinChanges(const bool completion)
{
    using namespace devour::client;
#ifdef _WIN32
    QTemporaryDir temporary(canonicalRoutingFixtureTemplate());
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
#else
    QTemporaryDir temporary;
    const auto root = std::filesystem::path(temporary.path().toStdString());
#endif
    expect(temporary.isValid(), "activation TLS fixture cannot create temporary routing cache");
    ActivationDoorIdentity trusted;
    ActivationDoorIdentity wrong;
    ActivationTlsDoor first(trusted, &wrong, completion);
    ActivationTlsDoor second(trusted);
    auto versions = std::make_shared<StartupVersions>();
    auto pending = std::make_unique<StartupPending>(completion);
    const auto* const journal = pending.get();
    auto runtime = devour::app::makeConfiguredClientLifecycleRuntime({
        .rootDirectory = root,
        .agentClient = std::make_unique<StartupAgent>(std::make_shared<StartupIpcCounts>(), AgentEncryptionIdentity{}),
        .credentialStore = std::make_unique<StartupCredentials>(),
        .pendingEnrollmentStore = std::move(pending),
        .controlOperationJournal = std::make_unique<StartupJournal>(),
        .profileVersionStore = versions, .profileVersionReset = versions, .catalogVersionStore = versions,
        .policyVersionStore = versions, .catalogRefreshStateStore = std::make_unique<StartupSchedule>(),
        .bootstrapApiSpkiPin = trusted.pin});
    std::array<std::uint8_t, AccessKeySecretBytes> accessMaterial{};
    accessMaterial.fill(0x24);
    const std::array endpoints{AccessKeyEndpoint{{127U, 0U, 0U, 1U}, first.serverPort()},
        AccessKeyEndpoint{{127U, 0U, 0U, 1U}, second.serverPort()}};
    const auto result = runtime->activate(formatAccessKey(accessMaterial, endpoints));
    std::vector<QByteArray> firstRequests{"GET /healthz HTTP/1.1"};
    if (completion) firstRequests.push_back("POST /v1/enrollment/challenge HTTP/1.1");
    expect(first.requests == firstRequests && first.wrongHandshakes > 0U,
        "activation fixture did not establish the health pin and reject the changed certificate before POST delivery");
    const QByteArray expected = completion ? "POST /v1/enrollment/complete HTTP/1.1" : "POST /v1/enrollment/challenge HTTP/1.1";
    expect(!second.requests.empty() && second.requests.back() == expected &&
        result.apiError == ClientApiError::InvalidResponse,
        "activation TLS refusal stranded the next trusted door: " + std::string(clientApiErrorCode(result.apiError)));
    if (completion) {
        expect(second.requests.size() == 1U && result.pendingEnrollment && journal->saves.size() == 2U &&
            journal->saves[0].first == "https://127.0.0.1:" + std::to_string(first.serverPort()) &&
            journal->saves[1].first == "https://127.0.0.1:" + std::to_string(second.serverPort()) &&
            journal->saves[0].second == journal->saves[1].second,
            "completion fallback recreated the pending operation or did not persist its new proof origin");
    }
}

void runCachedBootstrapHarness(const unsigned clockRefusals = 0U, const bool previousBootElapsed = false,
    const bool processRestart = false)
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalRoutingFixtureTemplate());
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "cannot create startup fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    expect(devour::app::saveClientBootstrapOrigins(root, {.origins = {"https://192.0.2.1:443"}}),
        "cannot store synthetic public bootstrap routing hint");
    auto agentIdentity = generateAgentEncryptionIdentity();
    expect(agentIdentity.loaded(), "cannot generate synthetic agent identity");
    auto deviceIdentity = devour::client::generateDeviceIdentityForAgent(agentIdentity.material->identity);
    expect(deviceIdentity.generated(), "cannot generate synthetic device identity");
    devour::client::EnrolledDeviceCredentials credentials{
        .identity = std::move(*deviceIdentity.identity),
        .deviceId = "22222222-2222-4222-8222-222222222222",
        .profileId = "11111111-1111-4111-8111-111111111111",
        .refreshFamilyId = "55555555-5555-4555-8555-555555555555",
        .refreshCredential = devour::profile::SecretBytes(std::vector<std::uint8_t>(32U, 1U))};
    QJsonArray candidates;
    for (int index = 0; index < 2; ++index) {
        candidates.append(QJsonObject{
            {"candidate_id", index == 0 ? "33333333-3333-4333-8333-333333333333" : "44444444-4444-4444-8444-444444444444"},
            {"entry_code", index == 0 ? "enx" : "enx2"}, {"fault_domain", index == 0 ? "rack/a" : "rack/b"},
            {"protocol", "wg_adaptive"}, {"priority", index == 0 ? 100 : 90}, {"transport", "udp"},
            {"probe_policy", "tunnel-native+https204"}, {"config_envelope", QJsonObject{
                {"version", 1}, {"recipient_key_id", QString::fromStdString(credentials.identity.encryptionKeyId)},
                {"ciphertext", "AQIDBA=="}}}});
    }
    const auto now = QDateTime::currentDateTimeUtc();
    QJsonObject document{{"schema", 1}, {"profile_id", QString::fromStdString(credentials.profileId)},
        {"device_id", QString::fromStdString(credentials.deviceId)}, {"version", 42},
        {"issued_at", now.addSecs(-60).toString(Qt::ISODate)}, {"expires_at", now.addSecs(3600).toString(Qt::ISODate)},
        {"min_client_version", "0.1.0"}, {"strategy", "auto"}, {"candidates", candidates},
        {"exit_policy", QJsonObject{{"region", "de"}, {"server_managed_failover", true}}},
        {"failover", QJsonObject{{"failure_threshold", 2}, {"connect_grace_sec", 30}, {"candidate_cooldown_sec", 300},
            {"minimum_dwell_sec", 60}, {"max_switches_per_15m", 6}, {"preempt_to_primary", false}}}};
    if (previousBootElapsed || clockRefusals != 0U) {
        document["schema"] = 2;
        document.remove("expires_at");
        document["refresh_after"] = now.addSecs(300).toString(Qt::ISODate);
        document["not_before"] = now.addSecs(-60).toString(Qt::ISODate);
        document["offline_usable_until"] = now.addSecs(1800).toString(Qt::ISODate);
        document["continue_existing_until"] = now.addSecs(2400).toString(Qt::ISODate);
        document["not_after"] = now.addSecs(3600).toString(Qt::ISODate);
        document["epoch"] = 7;
        document["boot_session_id"] = QString(64, QLatin1Char('b'));
        // The service can restore a previously accepted profile from another
        // boot, whose issuance elapsed time exceeds this boot's capabilities.
        document["boot_elapsed_milliseconds"] = previousBootElapsed ? 100000 : 5000;
    }
    const auto payload = QJsonDocument(document).toJson(QJsonDocument::Compact);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    devour::profile::Ed25519PublicKey publicKey{};
    std::size_t keySize = publicKey.size();
    std::array<unsigned char, 64> signature{};
    std::size_t signatureSize = signature.size();
    expect(key && context && EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &keySize) == 1 &&
        EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
        EVP_DigestSign(context.get(), signature.data(), &signatureSize,
            reinterpret_cast<const unsigned char*>(payload.constData()), static_cast<std::size_t>(payload.size())) == 1,
        "cannot sign synthetic startup profile");
    document["signature"] = QJsonObject{{"alg", "ed25519"}, {"canonicalization",
        document["schema"].toInt() == 2 ? "devour-json-v2" : "devour-json-v1"},
        {"key_id", "startup-fixture"}, {"value", QString::fromLatin1(QByteArray(
            reinterpret_cast<const char*>(signature.data()), static_cast<qsizetype>(signatureSize)).toBase64())}};
    devour::profile::FileManifestCache cache(root / "profiles", 5U * 1024U * 1024U);
    expect(cache.store(credentials.profileId, QJsonDocument(document).toJson(QJsonDocument::Compact).toStdString()) ==
        devour::profile::ManifestCacheError::None, "cannot store signed startup profile");
    auto counts = std::make_shared<StartupIpcCounts>();
    counts->clockRefusals = clockRefusals;
    auto versions = std::make_shared<StartupVersions>();
    devour::profile::SystemWallClock fixtureClock;
    devour::profile::ManifestTrustService fixtureTrust({
        .expectedDeviceId = credentials.deviceId, .expectedRecipientKeyId = credentials.identity.encryptionKeyId,
        .currentClientVersion = {.major = 1}, .supportedProtocols = {"wg_adaptive"}, .supportedSchemas = {1U, 2U}},
        {{"startup-fixture", publicKey}}, *versions, fixtureClock);
    const auto verified = fixtureTrust.acceptForProfile(credentials.profileId,
        QJsonDocument(document).toJson(QJsonDocument::Compact).toStdString());
    expect(verified.accepted(), "synthetic cached profile verification failed: " +
        std::string(devour::profile::manifestErrorCode(verified.error)));
    const auto dependencies = [&](const unsigned process = 0U) {
        return devour::app::ConfiguredClientLifecycleDependencies{
            .rootDirectory = root, .agentClient = std::make_unique<StartupAgent>(counts, agentIdentity.material->identity, process),
            .requireAgentEncryptionIdentity = true, .credentialStore = std::make_unique<StartupCredentials>(credentials),
            .pendingEnrollmentStore = std::make_unique<StartupPending>(), .controlOperationJournal = std::make_unique<StartupJournal>(),
            .profileVersionStore = versions, .profileVersionReset = versions, .catalogVersionStore = versions,
            .policyVersionStore = versions, .catalogRefreshStateStore = std::make_unique<StartupSchedule>(),
            .profileSigningKeys = devour::profile::TrustedSigningKeys{{"startup-fixture", publicKey}}};
    };
    const LocalAgentSessionSelection selected{.profileId = credentials.profileId, .deviceId = credentials.deviceId,
        .manifestVersion = 42U, .candidateId = "33333333-3333-4333-8333-333333333333"};
    if (processRestart) {
        StartupAgent diagnosticA(counts, agentIdentity.material->identity, 1U);
        expect(diagnosticA.connectSession(selected, "diagnostic-a-connect").succeeded() &&
            diagnosticA.disconnectSession("diagnostic-a-disconnect").succeeded(),
            "diagnostic process A did not connect and disconnect against the fake agent");
        counts->terminatedProcesses.push_back(1U);
    }
    const auto started = std::chrono::steady_clock::now();
    auto runtime = devour::app::makeConfiguredClientLifecycleRuntime(dependencies(processRestart ? 2U : 0U));
    auto snapshot = runtime->bootstrap();
    if (clockRefusals != 0U) {
        expect(!snapshot.profileReady && !snapshot.connectionProfile && snapshot.cachedProfileRetryPending &&
            snapshot.cachedConnection && snapshot.cachedConnection->candidates.size() == 2U &&
            snapshot.cachedConnection->exitRegion == "de" && counts->stages == 1U && counts->calls == 3U,
            "clock-refused cached bootstrap lost presentation, granted authority, or waited for a server request");
        snapshot = runtime->restageCachedProfile();
        expect(snapshot.profileReady && !snapshot.cachedProfileRetryPending && counts->stages == 2U &&
            counts->capabilities == 2U && counts->calls == 5U,
            "local cache retry did not stage the exact profile promptly before any server refresh");
    }
    const auto finished = std::chrono::steady_clock::now();
    expect(snapshot.profileReady && snapshot.state == devour::client::EnrollmentState::EnrolledOffline,
        "real configured cached bootstrap did not become Ready: profile=" + std::to_string(static_cast<int>(snapshot.profileError)) +
        " lifecycle=" + std::to_string(static_cast<int>(snapshot.error)));
    if (processRestart) {
        StartupAgent guiB(counts, agentIdentity.material->identity, 2U);
        expect(guiB.connectSession(selected, "gui-b-connect").succeeded(), "GUI B did not connect after its cached bootstrap");
        counts->terminatedProcesses.push_back(2U); // Inert force-kill model: no Disconnect RPC.
        runtime.reset();
        expect(counts->activeProcess == 2U && counts->disconnects == 1U,
            "destroying GUI B cleaned up the surviving fake agent session");
        auto freshRuntime = devour::app::makeConfiguredClientLifecycleRuntime(dependencies(3U));
        const auto recovered = freshRuntime->bootstrap();
        StartupAgent guiC(counts, agentIdentity.material->identity, 3U);
        const auto connected = guiC.connectSession(selected, "gui-c-connect");
        expect(recovered.profileReady && recovered.state == devour::client::EnrollmentState::EnrolledOffline &&
            !recovered.initializationFailure && !recovered.identityReactivationRequired &&
            recovered.connectionProfile && recovered.connectionProfile->deviceId == credentials.deviceId &&
            recovered.connectionProfile->profileId == credentials.profileId && connected.succeeded() &&
            counts->activeProcess == 3U && counts->capabilities == 2U && counts->stages == 2U &&
            counts->connects == 3U && counts->disconnects == 1U,
            "fresh GUI C did not reach Ready/connect using the original credentials and cached profile");
        std::cout << "PROCESS_RECOVERY_HARNESS processes=3 modeled_termination=1 service_restarts=0"
            " access_key_submissions=0 credential_mutations=0 ready_bootstraps=2 connects=" << counts->connects << '\n';
        return;
    }
    std::cout << "STARTUP_HARNESS ipc_delay_ms=30 calls_at_stage=" << counts->callsAtStage <<
        " capabilities=" << counts->capabilities << " diagnostic_capabilities=" << counts->diagnostics <<
        " stage_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(counts->stageTime - started).count() <<
        " ready_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(finished - started).count() << '\n';
    expect(counts->callsAtStage == (clockRefusals == 0U ? 3U : 5U) &&
        counts->capabilities == (clockRefusals == 0U ? 1U : 2U) && counts->diagnostics == 0U,
        "cached startup must use only Capabilities, EncryptionIdentity and StageProfile");
    (void)runtime->loadSavedDiagnostics({});
    (void)runtime->loadSavedDiagnostics({});
    expect(counts->diagnostics == 1U, "diagnostic capability was not loaded lazily once after Ready");
}

void cachedBootstrapCountsAndTimesActualAgentRequests() { runCachedBootstrapHarness(); }
void cachedPreviousBootElapsedIsDecidedByTheAgent() { runCachedBootstrapHarness(0U, true); }
void cachedClockRefusalRetriesStagingBeforeAnyServerRoundTrip() { runCachedBootstrapHarness(1U); }
void cachedBootstrapSurvivesKilledGuiWithoutNewEnrollment() { runCachedBootstrapHarness(0U, false, true); }

void expectDirect(const ConfiguredClientApiRoute& capture, const std::string& message)
{
    expect(capture.available && !capture.required && !capture.route, message);
}

void historicalErrorsAreAnExplicitAllowlist()
{
    constexpr std::array<bool, 17U> permitted{
        true, false, true, false, false, false, false, false, false,
        false, false, false, true, true, true, true, true};
    for (std::size_t index = 0U; index < permitted.size(); ++index) {
        const LocalAgentSessionResult status{.sessionError = static_cast<LocalAgentSessionError>(index)};
        expect(isConfirmedDisconnectedApiState(status) == permitted[index],
            "historical session error classification changed for numeric code " + std::to_string(index));
    }
    for (const auto error : {-1, 17, 255}) {
        expect(!isConfirmedDisconnectedApiState({.sessionError = static_cast<LocalAgentSessionError>(error)}),
            "unknown historical session error permitted direct transport");
    }
    const LocalAgentSessionResult recovered{.sessionError = LocalAgentSessionError::RecoveryFailure};
    expect(!recovered.succeeded() && isConfirmedDisconnectedApiState(recovered),
        "lost historical connect outcome still blocks clean recovered issuance");
}

void infrastructureAndContradictoryStateNeverPermitDirect()
{
    for (int error = 1; error <= 9; ++error) {
        expect(!isConfirmedDisconnectedApiState({.error = static_cast<LocalAgentError>(error)}),
            "outer agent failure permitted direct transport");
    }
    expect(!isConfirmedDisconnectedApiState({.error = static_cast<LocalAgentError>(255)}),
        "unknown outer error permitted direct transport");
    for (const auto state : {LocalAgentConnectionState::Connected, LocalAgentConnectionState::CleanupRequired,
             static_cast<LocalAgentConnectionState>(0), static_cast<LocalAgentConnectionState>(255)}) {
        expect(!isConfirmedDisconnectedApiState({.sessionError = LocalAgentSessionError::RecoveryFailure, .state = state}),
            "non-disconnected state permitted direct transport");
    }
    expect(!isConfirmedDisconnectedApiState({.selection = selection()}),
        "disconnected status with a selection permitted direct transport");
}

void nativeErrorExceptionIsOnlyTheExactLinuxValidityMarker()
{
    for (int error = 0; error <= 16; ++error) {
        const auto code = static_cast<LocalAgentSessionError>(error);
        const bool timeError = code == LocalAgentSessionError::ProfileNotYetValid ||
            code == LocalAgentSessionError::ProfileExpired || code == LocalAgentSessionError::ClockUntrusted;
        expect(isConfirmedDisconnectedApiState({.sessionError = code, .adapterErrorCode = "linux_profile_validity"}) == timeError,
            "Linux validity marker escaped its exact typed error restriction");
        for (const auto marker : {"cleanup_failed", "linux_runtime_recovery_required", "linux_profile_validity_extra",
                 "Linux_profile_validity", "linux_profile_validity\n"}) {
            expect(!isConfirmedDisconnectedApiState({.sessionError = code, .adapterErrorCode = marker}),
                "native or unrecognized marker permitted direct transport");
        }
    }
}

void captureIsFreshExactAndIndependentOfLaterAgentMutation()
{
    FakeAgent direct;
    direct.status.sessionError = LocalAgentSessionError::RecoveryFailure;
    const auto recovered = captureClientApiTunnelRoute(direct);
    expect(recovered.available && !recovered.required && !recovered.route && direct.statusCalls == 1U && direct.routeCalls == 0U,
        "clean recovered status did not select an explicit direct operation");

    FakeAgent connected;
    connected.status.state = LocalAgentConnectionState::Connected;
    connected.status.selection = selection();
    const auto exact = route();
    const auto captured = captureClientApiTunnelRoute(connected);
    expect(captured.available && captured.required && captured.route == exact &&
        connected.statusCalls == 1U && connected.routeCalls == 1U,
        "connected operation did not capture the exact fresh tuple once");
    connected.status = {};
    connected.observedRoute = {.error = LocalAgentError::Unavailable};
    expect(captured.required && captured.route == exact,
        "later disconnect erased an in-flight captured route or selected direct fallback");
}

void apiAvailabilityDoesNotDependOnAgentOrAnUnusableTunnel()
{
    for (unsigned scenario = 0U; scenario < 10U; ++scenario) {
        FakeAgent agent;
        agent.status.state = LocalAgentConnectionState::Connected;
        agent.status.selection = selection();
        switch (scenario) {
        case 0U: agent.observedRoute = {.error = LocalAgentError::Unavailable}; break;
        case 1U: agent.observedRoute.route->selection.manifestVersion += 1U; break;
        case 2U: agent.observedRoute.route->interfaceId = 0U; break;
        case 3U: agent.observedRoute.route->sourceAddresses.clear(); break;
        case 4U: agent.observedRoute.route->dnsServers = {"host.example.test"}; break;
        case 5U: agent.throwRoute = true; break;
        case 6U: agent.throwStatus = true; break;
        case 7U: agent.status.error = LocalAgentError::Unavailable; break;
        case 8U: agent.status.adapterErrorCode = "native_failure"; break;
        case 9U: agent.status.sessionError = LocalAgentSessionError::HealthUnavailable; break;
        }
        agent.afterRoute = [&] { agent.status = {}; };
        expectDirect(captureClientApiTunnelRoute(agent),
            "unusable agent/tunnel blocked control-plane recovery in scenario " + std::to_string(scenario));
        expect(agent.statusCalls == 1U && agent.routeCalls <= 1U,
            "failed route was retried through a disconnected status fallback");
    }
    FakeAgent noService;
    noService.status.error = LocalAgentError::Unavailable;
    expectDirect(captureClientApiTunnelRoute(noService), "unavailable service blocked control-plane recovery");
    expect(noService.routeCalls == 0U, "unavailable service reached a route read");
    for (const auto state : {LocalAgentConnectionState::Disconnected, LocalAgentConnectionState::CleanupRequired,
             static_cast<LocalAgentConnectionState>(255)}) {
        FakeAgent failed;
        failed.status = {.sessionError = LocalAgentSessionError::RecoveryFailure,
            .adapterErrorCode = "native_adapter_unavailable", .state = state};
        expectDirect(captureClientApiTunnelRoute(failed), "historical adapter/cleanup failure blocked the API");
        expect(failed.routeCalls == 0U, "non-connected state consulted a stale route");
    }
}

void keyBootstrapHintsAreBoundedAndNeverContainASecret()
{
    using devour::app::ConfiguredClientBootstrapOrigins;
    using devour::app::validClientBootstrapOrigins;
    const ConfiguredClientBootstrapOrigins one{
        .origins = {"https://192.0.2.10:8443"}};
    const ConfiguredClientBootstrapOrigins two{
        .origins = {"https://192.0.2.10:8443", "https://198.51.100.20:443"},
        .selectedIndex = 1U};
    expect(validClientBootstrapOrigins(one) && validClientBootstrapOrigins(two),
        "one or two exact key doors were rejected");
    const std::vector<ConfiguredClientBootstrapOrigins> invalid{
        {}, {.origins = {one.origins[0]}, .selectedIndex = 1U},
        {.origins = {one.origins[0], one.origins[0]}},
        {.origins = {"https://192.0.2.10"}},
        {.origins = {"https://192.0.2.10:0"}},
        {.origins = {"https://192.0.2.10:65536"}},
        {.origins = {"https://192.0.2.10:08443"}},
        {.origins = {"https://0192.0.2.10:8443"}},
        {.origins = {"https://0.0.0.0:8443"}},
        {.origins = {"https://255.255.255.255:8443"}},
        {.origins = {"https://bootstrap.example:8443"}},
        {.origins = {"http://192.0.2.10:8443"}},
        {.origins = {"https://192.0.2.10:8443/path"}},
        {.origins = {"https://name@192.0.2.10:8443"}},
        {.origins = {"https://192.0.2.10:8443?query"}},
        {.origins = {"https://192.0.2.10:8443#fragment"}},
        {.origins = {one.origins[0], two.origins[1], "https://203.0.113.30:443"}},
    };
    for (const auto& value : invalid) expect(!validClientBootstrapOrigins(value),
        "unsafe or ambiguous stored key door was accepted");

#ifdef _WIN32
    QTemporaryDir temporary(canonicalRoutingFixtureTemplate());
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "temporary routing cache unavailable");
#ifdef _WIN32
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
#else
    const auto root = std::filesystem::path(temporary.path().toStdString());
#endif
    expect(devour::app::loadClientBootstrapOrigins(root).origins.empty(),
        "fresh runtime invented a bootstrap origin");
    expect(devour::app::saveClientBootstrapOrigins(root, two),
        "public key doors were not saved to normal user storage");
    const auto loaded = devour::app::loadClientBootstrapOrigins(root);
    expect(loaded.origins == two.origins && loaded.selectedIndex == 1U,
        "pending enrollment door did not survive restart");
    expect(!devour::app::saveClientBootstrapOrigins(root, invalid[2]) &&
        devour::app::loadClientBootstrapOrigins(root).origins == two.origins,
        "invalid replacement overwrote the last checked key doors");
    const auto path = root / "api-bootstrap" / "origins-v2";
    const std::string corrupt = "devour-key-bootstrap-v2\n0\nhttps://192.0.2.10:8443\nextra\n";
    expect(devour::profile::storage::atomicWriteFile(path,
        std::span(reinterpret_cast<const std::uint8_t*>(corrupt.data()), corrupt.size())) ==
        devour::profile::storage::AtomicWriteError::None,
        "corrupt routing fixture could not be written");
    expect(devour::app::loadClientBootstrapOrigins(root).origins.empty(),
        "corrupt routing hints created an origin or numeric fallback");
}

void transportFallbackIsBoundedAndNeverOverridesAnAuthenticatedAnswer()
{
    using devour::client::ClientApiError;
    const auto transportFailed = [](const ClientApiError error) { return error == ClientApiError::TransportFailure; };
    for (const auto answer : {ClientApiError::None, ClientApiError::Revoked, ClientApiError::Unauthorized,
             ClientApiError::InvalidResponse, ClientApiError::Cancelled, ClientApiError::RateLimited,
             ClientApiError::ProvisioningFailed, ClientApiError::ServerUnavailable,
             ClientApiError::RequestTimeout, ClientApiError::RequestInProgress}) {
        unsigned calls = 0U;
        unsigned moves = 0U;
        const auto result = devour::app::retryConfiguredClientApiDoors(5U,
            [&] { ++calls; return answer; }, transportFailed, [&] { ++moves; return true; });
        expect(result == answer && calls == 1U && moves == 0U,
            "an authenticated refusal/cancellation was hidden by door fallback");
    }
    for (const std::size_t budget : {1U, 3U, 5U}) {
        unsigned calls = 0U;
        unsigned moves = 0U;
        expect(devour::app::retryConfiguredClientApiDoors(budget,
            [&] { ++calls; return ClientApiError::TransportFailure; }, transportFailed,
            [&] { ++moves; return true; }) == ClientApiError::TransportFailure &&
            calls == budget && moves == budget - 1U,
            "unreachable doors escaped the operation/pending-enrollment attempt bound");
    }
    unsigned calls = 0U;
    unsigned moves = 0U;
    expect(devour::app::retryConfiguredClientApiDoors(5U,
        [&] { ++calls; return ClientApiError::TransportFailure; }, transportFailed,
        [&] { ++moves; return false; }) == ClientApiError::TransportFailure && calls == 1U && moves == 1U,
        "failed origin selection resent a credential to the old door");
}

void failedSessionRenewalStartsAtAnotherDoorNextTime()
{
    using devour::client::ClientApiError;
    struct Session { ClientApiError apiError; };
    bool failed = false;
    unsigned moves = 0U;
    unsigned calls = 0U;
    const auto attempt = [&](const ClientApiError answer) {
        return devour::app::renewSessionThroughNextDoor(failed, [&] { ++moves; },
            [&] { ++calls; return Session{answer}; }).apiError;
    };
    for (const auto broken : {ClientApiError::ServerUnavailable, ClientApiError::RequestTimeout}) {
        moves = calls = 0U;
        expect(attempt(broken) == broken && calls == 1U && moves == 0U,
            "an ambiguous session renewal was replayed within one attempt");
        expect(attempt(broken) == broken && calls == 2U && moves == 1U,
            "the next session renewal returned to the door that failed");
        expect(attempt(ClientApiError::None) == ClientApiError::None && moves == 2U &&
            attempt(ClientApiError::None) == ClientApiError::None && moves == 2U,
            "a door that renewed the session was left");
    }
    moves = 0U;
    for (const auto answer : {ClientApiError::Unauthorized, ClientApiError::Revoked, ClientApiError::RateLimited,
             ClientApiError::TransportFailure, ClientApiError::Cancelled}) (void)attempt(answer);
    expect(moves == 0U, "an authenticated answer or a local failure moved the session to another door");
}

void readDoorFallbackKeepsMutationAndTrustBoundaries()
{
    using devour::client::ClientApiError;
    using devour::app::configuredClientApiDoorRetryAllowed;
    for (const auto error : {ClientApiError::RequestTimeout, ClientApiError::ServerUnavailable}) {
        expect(configuredClientApiDoorRetryAllowed(error, true), "safe read did not rotate on a dead TLS door");
        expect(!configuredClientApiDoorRetryAllowed(error, false), "ambiguous mutation was resent to another door");
    }
    expect(configuredClientApiDoorRetryAllowed(ClientApiError::TlsIntercepted, true) &&
        configuredClientApiDoorRetryAllowed(ClientApiError::TlsIntercepted, false),
        "a pre-delivery TLS refusal did not allow another trusted door");
    for (const auto error : {ClientApiError::Unauthorized, ClientApiError::Revoked,
             ClientApiError::InvalidResponse, ClientApiError::ProvisioningFailed,
             ClientApiError::RateLimited, ClientApiError::Cancelled})
        expect(!configuredClientApiDoorRetryAllowed(error, true), "authenticated or trust refusal was treated as infrastructure");
}

void profileBootBindingRefusesLocallyBeforeAnyRequest()
{
    using devour::app::configuredProfileBootContextError;
    expect(configuredProfileBootContextError({}) == LocalAgentError::Unavailable,
        "missing IPC allowed an empty profile boot binding");
    expect(configuredProfileBootContextError({.admissionError=LocalAgentError::AuthenticationRequired}) ==
        LocalAgentError::AuthenticationRequired, "pipe identity rejection lost its repair cause");
    expect(configuredProfileBootContextError({.available=true,.protocolVersion=LocalAgentProtocolVersion}) ==
        LocalAgentError::ProtocolVersionMismatch, "malformed capabilities allowed a profile request");
    LocalAgentCapabilities capabilities{.available=true,.protocolVersion=LocalAgentProtocolVersion,
        .profileBootId=std::string(64U, 'a'),.profileBootElapsedMilliseconds=42U};
    expect(configuredProfileBootContextError(capabilities) == LocalAgentError::None,
        "valid fresh service binding was rejected");
    capabilities.profileBootId = "not-a-boot-id";
    expect(configuredProfileBootContextError(capabilities) == LocalAgentError::ProtocolVersionMismatch,
        "invalid boot-id was allowed into the API contract");
}

void unsupportedSignedDoorDoesNotEndTheBoundedWalk()
{
    using devour::app::ConfiguredClientApiDoorPosition;
    std::vector<ConfiguredClientApiDoorPosition> attempted;
    expect(devour::app::advanceConfiguredClientApiDoor({true, 0U}, 3U, 2U,
        [&](const auto door) {
            attempted.push_back(door);
            return door.signedPolicy && door.index == 2U;
        }), "unsupported middle signed origin hid a later healthy origin");
    expect(attempted.size() == 2U && attempted[0].signedPolicy && attempted[0].index == 1U &&
        attempted[1].signedPolicy && attempted[1].index == 2U, "origin walk repeated the failed starting door");
    attempted.clear();
    expect(devour::app::advanceConfiguredClientApiDoor({true, 0U}, 3U, 2U,
        [&](const auto door) { attempted.push_back(door); return !door.signedPolicy; }),
        "unsupported signed origins hid the original key fallback");
    expect(attempted.size() == 3U && !attempted.back().signedPolicy && attempted.back().index == 0U,
        "key fallback was not reached in the same bounded walk");
    attempted.clear();
    expect(devour::app::advanceConfiguredClientApiDoor({true, 2U}, 3U, 2U,
        [&](const auto door) { attempted.push_back(door); return !door.signedPolicy; }),
        "unavailable signed doors hid the original key fallback after a later signed selection");
    expect(attempted.size() == 3U && attempted[0].signedPolicy && attempted[0].index == 0U &&
        attempted[1].signedPolicy && attempted[1].index == 1U && !attempted[2].signedPolicy,
        "a later signed starting point skipped other signed pins before bootstrap fallback");
    unsigned calls = 0U;
    expect(!devour::app::advanceConfiguredClientApiDoor({true, 0U}, 3U, 2U,
        [&](const auto) { ++calls; return false; }) && calls == 4U,
        "unadoptable origins looped or returned to the starting origin");
}

void discoveryReusesOnlyTheCurrentAgentsValidIdentity()
{
    auto agent = generateAgentEncryptionIdentity();
    expect(agent.loaded(), "synthetic agent identity generation failed");
    auto identity = devour::client::generateDeviceIdentityForAgent(agent.material->identity);
    expect(identity.generated(), "synthetic enrolled identity generation failed");
    devour::client::EnrolledDeviceCredentials saved{
        .identity = std::move(*identity.identity),
        .deviceId = "11111111-1111-4111-8111-111111111111",
        .profileId = "22222222-2222-4222-8222-222222222222",
        .refreshFamilyId = "33333333-3333-4333-8333-333333333333",
    };
    const auto compatible = [&] { return devour::app::clientApiDiscoveryCredentialsCompatible(
        saved, agent.material->identity); };
    expect(compatible(), "valid existing device could not recover only its API addresses");
    saved.identity.encryptionPublicKey[0] ^= 1U;
    expect(!compatible(), "old or foreign agent identity entered address-only recovery");
    saved.identity.encryptionPublicKey[0] ^= 1U;
    saved.deviceId = "not-a-device";
    expect(!compatible(), "invalid saved identity entered address-only recovery");
    saved.deviceId = "11111111-1111-4111-8111-111111111111";
    devour::client::ClientControlOperationRecord operation{
        .idempotencyKey = "44444444-4444-4444-8444-444444444444",
        .deviceId = saved.deviceId,
        .profileId = saved.profileId,
        .refreshFamilyId = saved.refreshFamilyId,
        .signingPublicKey = saved.identity.signingPublicKey,
        .encryptionKeyId = saved.identity.encryptionKeyId,
        .retryUntilUnixSeconds = 1234567890,
        .requestCredential = devour::profile::SecretBytes(std::vector<std::uint8_t>(32U, 0x42U)),
    };
    const auto operationCompatible = [&] { return devour::app::clientApiDiscoveryOperationCompatible(
        operation, saved); };
    expect(operationCompatible(), "matching pending refresh blocked address-only discovery");
    operation.deviceId = "55555555-5555-4555-8555-555555555555";
    expect(!operationCompatible(), "another device's pending operation granted discovery");
    operation.deviceId = saved.deviceId;
    operation.signingPublicKey[0] ^= 1U;
    expect(!operationCompatible(), "different signing identity in pending operation was accepted");
    operation.signingPublicKey[0] ^= 1U;
    operation.phase = devour::client::ClientControlOperationPhase::Applied;
    expect(!operationCompatible(), "malformed applied journal granted address-only discovery");
    saved.identity.signingPublicKey[0] ^= 1U;
    expect(!compatible(), "tampered signing identity entered address-only recovery");
}

#ifdef _WIN32
void realDpapiLegacyPendingConflictRequiresIndependentEnrollment()
{
    using namespace devour::client;
    QTemporaryDir temporary(canonicalRoutingFixtureTemplate());
    expect(temporary.isValid(), "cannot create isolated DPAPI stale-state fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    std::filesystem::create_directories(root / "credentials");
    std::filesystem::create_directories(root / "pending");
    auto oldAgent = generateAgentEncryptionIdentity();
    auto currentAgent = generateAgentEncryptionIdentity();
    expect(oldAgent.loaded() && currentAgent.loaded(), "cannot generate synthetic agent keys");
    auto old = generateDeviceIdentityForAgent(oldAgent.material->identity);
    auto attempted = generateDeviceIdentityForAgent(currentAgent.material->identity);
    expect(old.generated() && attempted.generated(), "cannot generate synthetic device signing keys");
    WindowsDpapiDeviceCredentialStore credentials(root / "credentials");
    WindowsDpapiPendingEnrollmentStore pending(root / "pending");
    EnrolledDeviceCredentials saved{.identity = std::move(*old.identity),
        .deviceId = "11111111-1111-4111-8111-111111111111",
        .profileId = "22222222-2222-4222-8222-222222222222",
        .refreshFamilyId = "33333333-3333-4333-8333-333333333333",
        .refreshCredential = devour::profile::SecretBytes(std::vector<std::uint8_t>(32U, 0x42U))};
    PendingEnrollmentCompletion journal{.identity = std::move(*attempted.identity),
        .idempotencyKey = "44444444-4444-4444-8444-444444444444",
        .challengeId = "55555555-5555-4555-8555-555555555555",
        .challengeNonce = "synthetic_nonce", .retryUntilUnixSeconds = 2'000'000'000,
        .apiOrigin = "https://192.0.2.1:8443"}; // origin-only legacy extension, no accessKeyId
    const auto credentialSave = credentials.save(saved);
    const auto pendingSave = pending.save(journal);
    expect(credentialSave == DeviceCredentialStoreError::None && pendingSave == PendingEnrollmentStoreError::None,
        "real DPAPI writes refused: credential=" + std::to_string(static_cast<int>(credentialSave)) +
        " pending=" + std::to_string(static_cast<int>(pendingSave)));
    QFile oldCiphertext(QString::fromStdWString((root / "credentials/device-credentials.dpapi").wstring()));
    QFile pendingCiphertext(QString::fromStdWString((root / "pending/pending-enrollment.dpapi").wstring()));
    expect(oldCiphertext.open(QIODevice::ReadOnly) && pendingCiphertext.open(QIODevice::ReadOnly),
        "cannot capture synthetic encrypted backup bytes");
    const auto beforeCredentials = oldCiphertext.readAll();
    const auto beforePending = pendingCiphertext.readAll();
    oldCiphertext.close(); pendingCiphertext.close();
    expect(!beforeCredentials.startsWith("RBDC0001") && !beforePending.startsWith("RBPE0001"),
        "fixture accidentally persisted plaintext instead of user DPAPI");
    const ClientControlOperationLoad noControl{.error = ClientControlOperationJournalError::NotFound};
    const auto classify = [&] {
        return devour::app::localEnrollmentRequiresFreshAccount(credentials.load(), pending.load(),
            noControl, currentAgent.material->identity, true);
    };
    expect(classify(), "real valid legacy pending plus different credentials dead-ended on old identity");
    expect(!devour::app::localEnrollmentRequiresFreshAccount(credentials.load(), pending.load(),
        noControl, std::nullopt, true), "unavailable service was treated as obsolete local identity");
    // Identified compatible pending is exactly the same-key replay contract.
    journal.accessKeyId = std::string(AccessKeyIdCharacters, 'a');
    expect(pending.save(journal) == PendingEnrollmentStoreError::None && !classify(),
        "compatible identifiable pending lost its original challenge/idempotency to fresh enrollment");
    journal.accessKeyId.clear();
    expect(pending.save(journal) == PendingEnrollmentStoreError::None, "cannot restore legacy shape");
    auto freshCredentials = credentials.load();
    auto freshPending = pending.load();
    freshPending.error = PendingEnrollmentStoreError::StorageFailure;
    freshPending.pending.reset();
    freshCredentials.error = DeviceCredentialStoreError::StorageFailure;
    freshCredentials.credentials.reset();
    expect(!devour::app::localEnrollmentRequiresFreshAccount(freshCredentials, freshPending,
        noControl, currentAgent.material->identity, true), "transient I/O spent a new identity");
    freshPending.error = PendingEnrollmentStoreError::UnprotectFailure;
    expect(devour::app::localEnrollmentRequiresFreshAccount(freshCredentials, freshPending,
        noControl, currentAgent.material->identity, true), "unreadable encrypted old state offered no independent-key recovery");
    expect(oldCiphertext.open(QIODevice::ReadOnly) && oldCiphertext.readAll() == beforeCredentials,
        "classification modified the old encrypted credential backup");
    // The save above intentionally replaced only our synthetic pending record;
    // classification itself never retires or clears it.
    const auto retained = pending.load();
    expect(retained.loaded() && retained.pending->accessKeyId.empty() &&
        retained.pending->idempotencyKey == journal.idempotencyKey &&
        retained.pending->identity.signingPublicKey == journal.identity.signingPublicKey,
        "classification mutated pending identity or operation");
}
#endif

} // namespace

int main(int argc, char** argv)
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"first native proof defers route IPC without direct fallback", firstNativeProofDefersOptionalRouteWithoutDirectFallback},
        {"primary admission fences an in-progress route capture", primaryAdmissionDuringRouteCaptureStopsTheNextPipeRead},
        {"proof priority is scoped and released on destruction", proofPriorityIsScopedAcrossControllersAndDestruction},
        {"failed room GET retains the complete roster without mutation replay", failedRoomReadKeepsTheCompleteRosterWithoutReplayingMutation},
        {"complete room GET owns the list and transient invite", completeRoomReadOwnsTheListAndInviteIsNeverCached},
        {"operator country probe keeps the authorized TCP pin", operatorCountryProbeKeepsTheAuthorizedTcpPinRepresentation},
        {"bootstrap SPKI hex composes the actual transport", bootstrapSpkiHexIsConvertedBeforeTransportComposition},
        {"cached bootstrap counts and times real agent requests", cachedBootstrapCountsAndTimesActualAgentRequests},
        {"accepted previous-boot cached elapsed reaches privileged staging", cachedPreviousBootElapsedIsDecidedByTheAgent},
        {"cached clock refusal retries staging before a server round trip", cachedClockRefusalRetriesStagingBeforeAnyServerRoundTrip},
        {"fresh GUI reuses credentials after modeled process death", cachedBootstrapSurvivesKilledGuiWithoutNewEnrollment},
        {"protected pending origin survives missing bootstrap cache", authenticatedPendingOriginDoesNotDependOnBootstrapHints},
        {"historical disconnected error allowlist", historicalErrorsAreAnExplicitAllowlist},
        {"infrastructure and contradictory state fail closed", infrastructureAndContradictoryStateNeverPermitDirect},
        {"exact Linux profile validity marker", nativeErrorExceptionIsOnlyTheExactLinuxValidityMarker},
        {"fresh immutable route capture", captureIsFreshExactAndIndependentOfLaterAgentMutation},
        {"API survives unavailable agent and unusable tunnel", apiAvailabilityDoesNotDependOnAgentOrAnUnusableTunnel},
        {"key bootstrap hints and restart persistence", keyBootstrapHintsAreBoundedAndNeverContainASecret},
        {"bounded transport fallback keeps authenticated answers", transportFallbackIsBoundedAndNeverOverridesAnAuthenticatedAnswer},
        {"failed session renewal starts at another door next time", failedSessionRenewalStartsAtAnotherDoorNextTime},
        {"safe read door fallback retains mutation and TLS boundaries", readDoorFallbackKeepsMutationAndTrustBoundaries},
        {"activation rotates after challenge TLS refusal", [] { activationRotatesAfterItsHealthProbePinChanges(false); }},
        {"activation preserves pending completion after TLS refusal", [] { activationRotatesAfterItsHealthProbePinChanges(true); }},
        {"missing and rejected IPC refuse profile locally", profileBootBindingRefusesLocallyBeforeAnyRequest},
        {"unsupported signed door does not end the bounded walk", unsupportedSignedDoorDoesNotEndTheBoundedWalk},
        {"address-only discovery keeps the existing agent identity", discoveryReusesOnlyTheCurrentAgentsValidIdentity},
#ifdef _WIN32
        {"real DPAPI legacy stale state allows independent enrollment", realDpapiLegacyPendingConflictRequiresIndependentEnrollment},
#endif
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
