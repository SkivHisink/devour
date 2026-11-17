#include "client_runtime/RuntimePresentationCommands.h"
#include "client_runtime/RuntimeLanguagePreferences.h"
#include "client_runtime/RuntimeLogReader.h"
#include "app/LocalNetworkController.h"
#include "app/OwnLocalNetworkController.h"
#include "app/DiagnosticsController.h"
#include "app/DiagnosticsSubmissionRuntime.h"
#include "client/LocalNetworkInvite.h"
#include "diagnostics/DiagnosticLog.h"
#include "../unit/RuntimeOwnerLeaseTestFixture.h"
#include "../helpers/RuntimeControlFixture.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <nlohmann/json.hpp>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <limits>
#include <memory>
#include <stdexcept>

namespace {
using namespace devour;
using namespace devour::client_runtime;
using Json = nlohmann::json;
constexpr auto Deployment = "11111111-1111-4111-8111-111111111111";
constexpr auto Device = "22222222-2222-4222-8222-222222222222";
constexpr auto Key = "33333333-3333-4333-8333-333333333333";
constexpr auto Network = "44444444-4444-4444-8444-444444444444";
constexpr auto Other = "55555555-5555-4555-8555-555555555555";
void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
void pumpUntil(const std::function<bool()>& condition, const char* message)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (!condition() && std::chrono::steady_clock::now() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::yieldCurrentThread();
    }
    check(condition(), message);
}
struct Owner {
    std::shared_ptr<runtime_test::Slot> slot = std::make_shared<runtime_test::Slot>();
    runtime_test::Provider provider{slot};
    RuntimeHostResult acquired = RuntimeFactoryHost::create(provider,
        [](const RuntimeMutationTicket&) { return std::make_unique<RuntimeComposition>(); });
    Owner() { check(acquired.host != nullptr, "test owner admission failed"); }
    RuntimeMutationTicket ticket() const { return acquired.host->ticket(); }
};
client::LocalNetworks operatorRoster()
{
    return {.available = true, .networks = {{.id = Network, .name = "Synthetic room", .entryCode = "own",
        .ownerDeviceId = Device, .members = {{.deviceId = Device, .name = "Mine", .tunnelAddresses = {"10.90.0.2"}},
            {.deviceId = Other, .name = "Other", .tunnelAddresses = {"10.90.0.3"}}}}},
        .activationSupported = true, .renameSupported = true};
}
client::OwnLocalNetworkBinding ownBinding()
{
    client::OwnLocalNetworkBinding result;
    result.metadata = {.deploymentId = Deployment, .entryCode = "own", .controlIpv4 = "10.90.0.1",
        .endpointIpv4 = "192.0.2.20", .endpointPort = 51820, .sourceIpv4 = "10.90.0.2"};
    result.metadata.serverPublicKey.fill(7U); result.metadata.peerPublicKey.fill(9U);
    result.selection = {Deployment, "06a18d46-345e-4513-8e8d-868460e9185c", 1U, Key};
    result.label = "Synthetic source"; return result;
}
struct OwnState {
    std::int64_t now{QDateTime::currentSecsSinceEpoch()};
    std::atomic<unsigned> mutations{0};
    std::atomic<unsigned> saves{0};
    bool hasRoom{true};
    std::string roomName{"Synthetic room"};
    std::vector<std::uint8_t> privateBytes;
    client::DevicePublicKey publicBytes{};
    std::string device;
    agent::LocalAgentTunnelRoute route{ownBinding().selection, 123U, {"10.90.0.2"}, {}};
};
class OwnAgent final : public agent::ILocalAgentClient {
public:
    explicit OwnAgent(std::shared_ptr<OwnState> state) : state_(std::move(state)) {}
    agent::LocalAgentCapabilities capabilities() override { return {}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    { return {.error = agent::LocalAgentError::Rejected}; }
    agent::LocalAgentTunnelRouteResult tunnelRoute() override { return {.route = state_->route}; }
private: std::shared_ptr<OwnState> state_;
};
Json ownMetadata()
{
    return { {"schema", 1}, {"deployment_id", Deployment}, {"entry_code", "own"},
        {"control_ipv4", "10.90.0.1"}, {"control_port", 8462},
        {"server_public_key", QByteArray(32, '\7').toBase64().toStdString()} };
}
client::OwnLocalNetworkOptions ownOptions(const std::shared_ptr<OwnState>& state, Owner& owner)
{
    client::OwnLocalNetworkOptions result;
    result.agentFactory = [state] { return std::make_unique<OwnAgent>(state); };
    result.now = [state] { return state->now; };
    result.storageMutationAdmission = [&owner](const auto& action) { return owner.ticket().run(action); };
    result.load = [state](const auto&) -> client::OwnLocalNetworkIdentityLoad {
        if (state->privateBytes.empty()) return {.missing = true};
        return {.identity = client::OwnLocalNetworkIdentity{state->publicBytes,
            profile::SecretBytes(state->privateBytes), state->device}};
    };
    result.save = [state](const auto&, const auto& identity) {
        ++state->saves; state->publicBytes = identity.publicKey;
        state->privateBytes = {identity.privateKey.bytes().begin(), identity.privateKey.bytes().end()};
        state->device = identity.deviceId; return true;
    };
    result.routeProof = [](const auto&, const auto&) { return true; };
    result.send = [state](const auto&, const auto&, const client::OwnLocalNetworkHttpRequest& request, std::stop_token) {
        auto response = ownMetadata();
        if (request.path == "/v1/self-hosted/challenge") {
            response["challenge_id"] = Other; response["nonce"] = std::string(43, 'a');
            response["expires_at"] = state->now + 60;
        } else if (request.path == "/v1/self-hosted/enroll") {
            response["device_id"] = Device; response["access_token"] = std::string(48, 's');
            response["access_expires_at"] = state->now + 300; response["credential_generation"] = 1;
        } else {
            if (request.method == "POST") {
                ++state->mutations;
                if (request.path.ends_with("/close") || request.path.ends_with("/leave")) state->hasRoom = false;
                else if (request.path == "/v1/local-networks" || request.path.ends_with("/join")) state->hasRoom = true;
                if (request.path == "/v1/local-networks") state->roomName = Json::parse(request.body).at("name").get<std::string>();
            }
            response["device_id"] = Device; response["roster_expires_at"] = state->now + 60;
            response["networks"] = Json::array();
            if (state->hasRoom) response["networks"].push_back({{"id", Network}, {"name", state->roomName},
                {"entry_code", "own"}, {"owner_device_id", Device}, {"members", Json::array({
                    {{"device_id", Device}, {"name", "Mine"}, {"online", true}, {"available_on_entry", true}, {"tunnel_addresses", {"10.90.0.2"}}},
                    {{"device_id", Other}, {"name", "Other"}, {"online", true}, {"available_on_entry", true}, {"tunnel_addresses", {"10.90.0.3"}}}})}});
        }
        return client::OwnLocalNetworkHttpReply{200, response.dump()};
    };
    return result;
}
class WallClock final : public profile::IWallClock {
public: std::chrono::system_clock::time_point now() const override { return std::chrono::system_clock::now(); }
};
struct AuxiliaryState {
    std::mutex mutex;
    agent::OpenVpnLanStatus status{.error = agent::LocalAgentError::None, .available = true};
    std::atomic<unsigned> connects{}, stops{}, releases{};
    bool rejectConnect{};
};
class AuxiliaryClient final : public agent::ILocalAgentClient {
public:
    explicit AuxiliaryClient(std::shared_ptr<AuxiliaryState> state) : state_(std::move(state)) {}
    agent::LocalAgentCapabilities capabilities() override { return {}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override { return {.error = agent::LocalAgentError::Rejected}; }
    agent::OpenVpnLanStatus openVpnLanStatus() override { const std::lock_guard lock(state_->mutex); return state_->status; }
    agent::OpenVpnLanStatus connectOpenVpnLan(agent::OpenVpnLanConnectRequest request, std::string key) override {
        check(request.profile.size() != 0U && request.routesText == "192.168.50.0/24" &&
            agent::isValidOpenVpnLanIdempotencyKey(agent::OpenVpnLanOperation::Connect, key),
            "auxiliary worker did not bind real private file/routes/idempotency input");
        const std::lock_guard lock(state_->mutex); ++state_->connects;
        if (state_->rejectConnect) return {.error = agent::LocalAgentError::Rejected, .errorCode = "lan_state_conflict", .available = true};
        state_->status = {.error = agent::LocalAgentError::None, .available = true, .connected = true,
            .protectionRetained = true, .interfaceLuid = 123U, .nativeAuthenticated = true, .routes = {"192.168.50.0/24"}};
        return state_->status;
    }
    agent::OpenVpnLanStatus disconnectOpenVpnLan(std::string key) override {
        check(agent::isValidOpenVpnLanIdempotencyKey(agent::OpenVpnLanOperation::Disconnect, key), "auxiliary Stop lost idempotency binding");
        const std::lock_guard lock(state_->mutex); ++state_->stops;
        state_->status.connected = state_->status.nativeAuthenticated = false; state_->status.interfaceLuid = 0U; return state_->status;
    }
    agent::OpenVpnLanStatus releaseOpenVpnLanProtection(std::string key) override {
        check(agent::isValidOpenVpnLanIdempotencyKey(agent::OpenVpnLanOperation::ReleaseProtection, key), "auxiliary release lost idempotency binding");
        const std::lock_guard lock(state_->mutex); ++state_->releases;
        state_->status = {.error = agent::LocalAgentError::None, .available = true}; return state_->status;
    }
private: std::shared_ptr<AuxiliaryState> state_;
};
void auxiliaryWorkflows()
{
    runtime_control_test::RuntimeFixture fixture;
    const auto started = fixture.adapter->dispatch(control::ControlRequest{.operationId = "a10-auxiliary-parent",
        .expectedRevision = fixture.snapshot().revision, .command = "connect"});
    check(started.accepted(), "auxiliary test did not admit real protected primary Connect");
    pumpUntil([&] { return fixture.controller->openVpnLanParentReady(); }, "auxiliary test primary did not become ready");
    auto state = std::make_shared<AuxiliaryState>();
    fixture.controller->setOpenVpnLanClientFactory([state] { return std::make_unique<AuxiliaryClient>(state); });
    pumpUntil([&] { return fixture.controller->openVpnLanAvailable() && !fixture.controller->openVpnLanBusy(); }, "auxiliary worker status did not initialize");
    const auto primaryConnects = fixture.native->connects.load(), primaryStops = fixture.native->disconnects.load();
    RuntimePresentationCommands commands({.runtime = fixture.controller.get(), .ticket = [&] { return fixture.state.ticket(); }});
    QTemporaryDir temporary(QDir::tempPath() + "/devour-a10-auxiliary-XXXXXX");
    check(temporary.isValid(), "auxiliary temporary profile root unavailable");
    QFile file(temporary.filePath("synthetic.ovpn"));
    check(file.open(QIODevice::WriteOnly) && file.write("synthetic-private-profile\n") == 26, "auxiliary synthetic profile write failed"); file.close();
    const QJsonObject parameters{{"profile_path", file.fileName()}, {"routes", "192.168.50.0/24"}};
    const auto connected = commands.execute("local-networks.aux-connect", parameters);
    check(connected.status == RuntimeCommandStatus::Pending && fixture.controller->runtimeAuxiliaryObservation().sequence == 1,
        "auxiliary Connect did not enqueue actual existing worker");
    fixture.controller->setOpenVpnLanStatusForTesting({.error = agent::LocalAgentError::None, .available = true, .connected = true,
        .protectionRetained = true, .interfaceLuid = 123U, .nativeAuthenticated = true, .routes = {"192.168.50.0/24"}});
    check(commands.completion("local-networks.aux-connect", parameters, connected).status == RuntimeCommandStatus::Pending,
        "generic old connected snapshot completed auxiliary request before exact callback");
    pumpUntil([&] { return !fixture.controller->runtimeAuxiliaryObservation().pending; }, "exact auxiliary Connect callback absent");
    check(commands.completion("local-networks.aux-connect", parameters, connected).status == RuntimeCommandStatus::Completed && state->connects == 1,
        "exact auxiliary Connect effect failed completion");
    fixture.controller->refreshOpenVpnLanStatus();
    pumpUntil([&] { return !fixture.controller->openVpnLanBusy(); }, "auxiliary status poll did not settle");
    check(fixture.controller->runtimeAuxiliaryObservation().sequence == 1 && fixture.controller->runtimeAuxiliaryObservation().completedSequence == 1,
        "status poll clobbered mutation receipt");
    check(commands.execute("local-networks.aux-release", {}).status == RuntimeCommandStatus::Rejected && state->releases == 0,
        "auxiliary connected release bypassed existing admission");
    const auto stopped = commands.execute("local-networks.aux-stop", {});
    check(stopped.status == RuntimeCommandStatus::Pending &&
        commands.completion("local-networks.aux-connect", parameters, connected).status == RuntimeCommandStatus::Superseded,
        "new auxiliary mutation did not supersede exact previous request binding");
    pumpUntil([&] { return !fixture.controller->runtimeAuxiliaryObservation().pending; }, "exact auxiliary Stop callback absent");
    check(commands.completion("local-networks.aux-stop", {}, stopped).status == RuntimeCommandStatus::Completed && state->stops == 1 &&
        fixture.controller->openVpnLanProtectionRetained(), "auxiliary Stop did not retain its separate protection/release policy");
    const auto released = commands.execute("local-networks.aux-release", {});
    check(released.status == RuntimeCommandStatus::Pending, "auxiliary release not enqueued");
    pumpUntil([&] { return !fixture.controller->runtimeAuxiliaryObservation().pending; }, "exact auxiliary release callback absent");
    check(commands.completion("local-networks.aux-release", {}, released).status == RuntimeCommandStatus::Completed && state->releases == 1,
        "exact auxiliary release effect was not observed");
    { const std::lock_guard lock(state->mutex); state->rejectConnect = true; }
    const auto rejected = commands.execute("local-networks.aux-connect", parameters);
    check(rejected.status == RuntimeCommandStatus::Pending, "auxiliary rejection fixture did not enqueue");
    pumpUntil([&] { return !fixture.controller->runtimeAuxiliaryObservation().pending; }, "auxiliary rejection callback absent");
    fixture.controller->setOpenVpnLanStatusForTesting({.error = agent::LocalAgentError::None, .available = true, .connected = true,
        .protectionRetained = true, .interfaceLuid = 123U, .nativeAuthenticated = true, .routes = {"192.168.50.0/24"}});
    check(commands.completion("local-networks.aux-connect", parameters, rejected).status == RuntimeCommandStatus::Rejected && state->connects == 2,
        "generic connected state hid exact auxiliary rejection");
    check(fixture.native->connects == primaryConnects && fixture.native->disconnects == primaryStops,
        "auxiliary commands manually stopped/restarted the primary tunnel");
}
}

void runLocalNetworkWorkflows()
{
    Owner owner;
    unsigned dispatched = 0;
    app::LocalNetworkController operatorRooms([&](client::LocalNetworkCommand request) {
        check(!request.audience.empty() && (request.action == client::LocalNetworkAction::Refresh || !request.idempotencyKey.empty()),
            "operator command lost real audience/idempotency binding");
        ++dispatched; return true;
    });
    operatorRooms.setSnapshot({.value = operatorRoster()}, Device, false, true);
    RuntimePresentationCommands commands({.localNetworks = &operatorRooms, .ticket = [&] { return owner.ticket(); }});
    const auto refresh = commands.execute("local-networks.refresh", {});
    check(refresh.status == RuntimeCommandStatus::Pending && dispatched == 1,
        "A10 room refresh did not dispatch the available controller backend");
    check(commands.execute("local-networks.create", {{"label", "Extra"}, {"entry", "own"}}).status == RuntimeCommandStatus::Busy,
        "busy operator room allowed another mutation");
    operatorRooms.setSnapshot({.value = operatorRoster()}, Device, false, true);
    check(commands.execute("local-networks.leave", {{"network_id", Network}}).status == RuntimeCommandStatus::Rejected,
        "owner room leave bypassed existing close policy");
    check(commands.execute("local-networks.join", {}, QByteArray("synthetic-invalid-invitation")).status == RuntimeCommandStatus::InvalidRequest,
        "invalid private invitation reached backend");
    const auto physical = commands.execute("lan.allow", {});
    check(physical.status == RuntimeCommandStatus::Unavailable && physical.reason == "physical_lan_backend_absent" &&
        !physical.source.isEmpty(), "room backend was misrepresented as physical LAN support");
    check(commands.snapshot().contains("rooms") && commands.snapshot().contains("auxiliary") && commands.snapshot().contains("physical_lan"),
        "physical LAN, rooms and auxiliary tunnel were merged");

    auto state = std::make_shared<OwnState>();
    app::OwnLocalNetworkController own(ownOptions(state, owner));
    app::LocalNetworkController rooms([](auto) { return false; });
    unsigned rosters = 0;
    QObject::connect(&own, &app::OwnLocalNetworkController::rosterAuthenticated, &own,
        [&](const QString&, const QString&, const QStringList& addresses, qint64) {
            check(addresses.empty() || addresses == QStringList{"10.90.0.3"}, "own source roster authenticated wrong destination");
            ++rosters;
        });
    rooms.setOwnSource(&own, true, "Synthetic source", Key, "own");
    own.setSource(ownBinding(), true);
    pumpUntil([&] { return rosters == 1; }, "own backend roster was not authenticated");
    RuntimePresentationCommands ownCommands({.localNetworks = &rooms, .ticket = [&] { return owner.ticket(); }});
    check(ownCommands.execute("local-networks.create", {{"label", "Extra"}}).status == RuntimeCommandStatus::Busy && state->mutations == 0,
        "own room mutation bypassed authenticated roster route barrier");
    own.routesApplied(true);
    const auto closed = ownCommands.execute("local-networks.remove", {{"network_id", Network}});
    check(closed.status == RuntimeCommandStatus::Pending, "own room close did not reach existing backend");
    check(ownCommands.completion("local-networks.remove", {}, closed).status == RuntimeCommandStatus::Pending,
        "old roster completed room close before backend response");
    pumpUntil([&] { return rosters == 2; }, "own close did not return an authenticated complete roster");
    check(state->mutations == 1 && state->saves == 2 && own.routesPending() && own.snapshot().value &&
        own.snapshot().value->networks.empty(), "own close claimed success without actual own backend/storage/roster effects");
    check(ownCommands.completion("local-networks.remove", {}, closed).status == RuntimeCommandStatus::Pending,
        "authenticated roster bypassed pending route barrier for completion");
    const auto serialized = QJsonDocument(ownCommands.snapshot()).toJson(QJsonDocument::Compact);
    check(!serialized.contains("access_token") && !serialized.contains("10.90.0.") && !serialized.contains("invite"),
        "ordinary local-network snapshot leaked invitation/token/route addresses");
    own.routesApplied(true);
    check(ownCommands.completion("local-networks.remove", {}, closed).status == RuntimeCommandStatus::Completed,
        "exact own close roster/routes did not complete the accepted request");
    client::LocalNetworkInvite invitation{Deployment, "own", Network,
        profile::SecretBytes(std::vector<std::uint8_t>(32U, 8U))};
    const auto invitationBytes = client::renderLocalNetworkInviteKey(invitation);
    check(invitationBytes.has_value(), "synthetic private invitation construction failed");
    const auto joined = ownCommands.execute("local-networks.join", {{"network_id", Network}}, QByteArray::fromStdString(*invitationBytes));
    check(joined.status == RuntimeCommandStatus::Pending,
        "valid private invitation did not reach actual own join backend");
    pumpUntil([&] { return rosters == 3; }, "private join did not return authenticated complete roster");
    check(state->mutations == 2 && own.snapshot().value && own.snapshot().value->networks.size() == 1,
        "private join claimed success without actual service membership effect");
    own.routesApplied(true);
    check(ownCommands.completion("local-networks.join", {}, joined).status == RuntimeCommandStatus::Completed,
        "exact private join was not completed after authenticated membership routes");
    check(ownCommands.execute("local-networks.remove", {{"network_id", Network}}).status == RuntimeCommandStatus::Pending,
        "second own close did not dispatch");
    pumpUntil([&] { return rosters == 4; }, "second own close did not settle roster");
    own.routesApplied(true);
    const auto created = ownCommands.execute("local-networks.create", {{"label", "Synthetic replacement"}});
    check(created.status == RuntimeCommandStatus::Pending,
        "own room create did not reach available backend");
    pumpUntil([&] { return rosters == 5; }, "own create did not authenticate complete roster");
    check(state->mutations == 4 && own.snapshot().value && own.snapshot().value->networks.size() == 1,
        "own create did not produce actual service/roster effect");
    own.routesApplied(false);
    check(ownCommands.completion("local-networks.create", {}, created).status == RuntimeCommandStatus::OutcomeUnknown,
        "failed roster routes falsely completed create");
    check(ownCommands.execute("local-networks.create", {{"label", "Extra"}}).status == RuntimeCommandStatus::Unavailable,
        "failed roster route application was advertised usable");
    const auto captured = owner.ticket(); owner.acquired.host->revoke();
    RuntimePresentationCommands revoked({.localNetworks = &operatorRooms, .ticket = [captured] { return captured; }});
    operatorRooms.setSnapshot({.value = operatorRoster()}, Device, false, true);
    const auto beforeRevoked = dispatched;
    check(!revoked.execute("local-networks.refresh", {}).accepted() && dispatched == beforeRevoked,
        "revoked runtime writer dispatched room command");
    auxiliaryWorkflows();
}

void runPresentationWorkflows()
{
    Owner owner;
    QTemporaryDir temporary(QDir::tempPath() + "/devour-a10-presentation-XXXXXX");
    check(temporary.isValid(), "presentation temporary root unavailable");
    const auto absolute = QFileInfo(temporary.path()).absoluteFilePath();
    check(!absolute.startsWith("W:", Qt::CaseInsensitive), "presentation test root resolved to forbidden W drive");
    QSettings settings(temporary.filePath("preferences.ini"), QSettings::IniFormat);
    RuntimeLanguagePreferences language(settings, [&](const auto& write) { return owner.ticket().run(write); });
    RuntimePresentationCommands commands({.language = &language, .ticket = [&] { return owner.ticket(); }});
    auto result = commands.execute("language", {{"language", "ru"}, {"language_revision", "0"}});
    check(result.status == RuntimeCommandStatus::Completed && settings.value("app/language").toString() == "ru" &&
        language.snapshot().revision == 1, "A10 language did not perform shared settings effect");
    check(commands.execute("language", {{"language", "en"}, {"language_revision", "0"}}).status == RuntimeCommandStatus::StaleRevision &&
        settings.value("app/language").toString() == "ru", "stale language revision overwrote shared preference");
    check(writeSharedLanguage(settings, "de") && language.snapshot().revision == 2,
        "GUI shared language writer did not advance the same revision");
    check(commands.execute("language", {{"language", "unsupported"}, {"language_revision", "2"}}).status == RuntimeCommandStatus::InvalidRequest,
        "unsupported language entered shared settings");
    check(!writeSharedLanguage(settings, "de") && language.snapshot().revision == 2, "unchanged GUI language advanced revision");

    diagnostics::stop();
    struct StopLog { ~StopLog() { diagnostics::stop(); } } stopLog;
    const auto logRoot = std::filesystem::path(temporary.path().toStdWString()) / "diagnostics";
    check(diagnostics::start({logRoot, diagnostics::Role::Client, 4096}), "actual fixture-owned diagnostic sink did not start");
    diagnostics::record(diagnostics::Event::ConnectionStateChanged,
        {{diagnostics::Field::Count, (std::numeric_limits<std::uint64_t>::max)()},
            {diagnostics::Field::ListenerLocalAddress0, 0x7f000001U}});
    check(diagnostics::flushForCrash(), "actual sink did not flush known event");
    RuntimeLogReader reader;
    const auto page = reader.read();
    check(page.result.status == RuntimeCommandStatus::Completed && page.result.payload.value("events").toArray().size() == 1 &&
        page.jsonl.contains("18446744073709551615") && !page.jsonl.contains("listener_local_address"),
        "bounded log reader did not project real sink event with exact numeric redaction");
    QFile sinkFile(QString::fromStdWString((logRoot / "diagnostic-current.jsonl").wstring()));
    check(sinkFile.open(QIODevice::ReadOnly) && sinkFile.readAll().contains("connection_state_changed"),
        "log reader used synthetic events without actual sink effect"); sinkFile.close();
    const auto empty = reader.read(page.next);
    check(empty.result.accepted() && empty.result.payload.value("events").toArray().isEmpty(), "log cursor replayed consumed event");
    check(reader.read({}, MaximumRuntimeLogEvents + 1).result.status == RuntimeCommandStatus::InvalidRequest,
        "log page size escaped bounded capacity");
    for (unsigned index = 0; index < 530; ++index) {
        diagnostics::record(diagnostics::Event::ConnectionCommand, {{diagnostics::Field::Count, index}});
        check(diagnostics::flushForCrash(), "bounded diagnostic rollover did not flush");
    }
    const auto gap = reader.read(page.next, 5);
    check(gap.result.payload.value("gap").toBool() && gap.result.payload.value("events").toArray().size() == 5 &&
        gap.jsonl.size() <= MaximumRuntimeLogExportBytes, "log retention gap/bounded export was hidden");
    const auto exported = commands.execute("logs.export", {{"limit", 5}});
    check(exported.status == RuntimeCommandStatus::Completed && !exported.payload.value("text").toString().isEmpty(),
        "explicit logs export did not return bounded sanitized bytes");
    const auto oldCursor = gap.next; diagnostics::stop();
    check(diagnostics::start({logRoot, diagnostics::Role::Client, 4096}), "fixture sink restart refused");
    diagnostics::record(diagnostics::Event::ProcessStarted); check(diagnostics::flushForCrash(), "restarted sink did not flush");
    check(reader.read(oldCursor).result.payload.value("gap").toBool(), "old log generation silently attached to successor");

    unsigned starts = 0, cancels = 0, submits = 0;
    app::DiagnosticUiFence fence{1, 2, 3, 0};
    app::DiagnosticsSubmissionRuntimeOptions options;
    options.identity = [] { return app::DiagnosticsRuntimeIdentity{{Deployment, Device}, true, true, true}; };
    options.currentProtocol = [] { return diagnostics::LocalDiagnosticProtocol::WireGuard; };
    options.currentAttempt = [&](const auto& expected) { return expected.accountGeneration == fence.accountGeneration &&
        expected.deviceGeneration == fence.deviceGeneration && expected.routeGeneration == fence.routeGeneration; };
    options.nativeStart = [&](auto, auto, const auto&) { ++starts; return app::DiagnosticsNativeUpdate{.available = true}; };
    options.nativeCancel = [&](auto, const auto&) { ++cancels; };
    options.submit = [&](const auto&, const auto&) { ++submits; return client::ClientApiResult<client::DiagnosticsSubmitResponse>{}; };
    app::DiagnosticsSubmissionConfiguration config; config.wallClock = std::make_shared<WallClock>();
    app::DiagnosticsSubmissionRuntime runtime(config, {}, {}, std::move(options));
    runtime.setContext(fence, diagnostics::LocalDiagnosticProtocol::WireGuard); fence = runtime.snapshot().fence;
    app::DiagnosticsController* controllerPointer = nullptr;
    app::DiagnosticsController controller({.dispatch = [&](const auto& command) {
        auto snapshot = runtime.execute(command); fence = snapshot.fence;
        controllerPointer->setSnapshot(std::move(snapshot)); return true;
    }, .currentFence = [&] { return fence; }});
    controllerPointer = &controller; controller.setSnapshot(runtime.snapshot());
    RuntimePresentationCommands diagnosticCommands({.diagnostics = &controller, .ticket = [&] { return owner.ticket(); }});
    check(diagnosticCommands.execute("diagnostics", {}).accepted() && starts == 0 && submits == 0,
        "reading diagnostics launched native checks or uploaded");
    const auto checked = diagnosticCommands.execute("diagnostics.check", {});
    const auto job = checked.payload.value("job_id").toString();
    check(checked.status == RuntimeCommandStatus::Pending && !job.isEmpty() && starts == 1 && submits == 0,
        "explicit diagnostic job did not execute existing diagnostic service");
    check(diagnosticCommands.completion("diagnostics.check", {}, checked).status == RuntimeCommandStatus::Pending,
        "incomplete real diagnostic job was prematurely completed");
    check(!diagnosticCommands.execute("diagnostics.cancel", {{"job_id", "foreign-job"}}).accepted() && cancels == 0,
        "foreign diagnostic job cancelled current operation");
    check(diagnosticCommands.execute("diagnostics.cancel", {{"job_id", job}}).accepted() && cancels == 1 && submits == 0,
        "exact diagnostic cancel did not reach existing native-cancel service");
    check(!diagnosticCommands.execute("diagnostics.cancel", {{"job_id", job}}).accepted() && cancels == 1,
        "diagnostic cancel replay dispatched twice");
    check(diagnosticCommands.completion("diagnostics.check", {}, checked).status == RuntimeCommandStatus::Superseded,
        "cancelled diagnostic job was completed by a later generic state");

    app::DiagnosticUiFence oldFence{11, 12, 13, 14};
    app::DiagnosticsController oldResults({.dispatch = [](const auto&) { return true; }, .currentFence = [&] { return oldFence; }});
    app::DiagnosticUiSnapshot old;
    diagnostics::ConnectionDiagnosticModel oldModel; old.model = oldModel.snapshot(); old.fence = oldFence;
    old.model.generation = {11, 13, 14}; old.model.state = diagnostics::ConnectionDiagnosticState::Results; old.checkAvailable = true;
    oldResults.setSnapshot(old);
    RuntimePresentationCommands oldCommands({.diagnostics = &oldResults, .ticket = [&] { return owner.ticket(); }});
    const auto unobserved = oldCommands.execute("diagnostics.check", {});
    check(unobserved.status == RuntimeCommandStatus::Pending, "negative diagnostic fixture did not admit request");
    oldResults.setSnapshot(old);
    check(oldCommands.completion("diagnostics.check", {}, unobserved).status == RuntimeCommandStatus::OutcomeUnknown,
        "generic old diagnostic Results completed an unobserved check intent");
}
