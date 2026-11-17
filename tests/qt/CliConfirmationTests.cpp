#include "../helpers/RuntimeControlFixture.h"
#include "app/SplitTunnelController.h"
#include "cli/CommandDispatcher.h"
#include "cli/CommandParser.h"
#include "cli/ControlClient.h"
#include "cli/JsonOutput.h"
#include "client_runtime/RuntimeCommands.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSettings>
#include <QTemporaryDir>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A10 confirmation contracts require headless QtCore/Network only"
#endif

void runCliExportTests();

// Actual A3 ownership, A4 intent, A5 framing and real split settings/controller.
// Only held-peer OS facts, protected storage and the lower agent/API are inert.
// No native console, pipe, service, DNS, network or installed settings are used.
namespace {
using namespace runtime_control_test;
namespace cli = devour::cli;

QJsonObject workflow(const QJsonObject& response)
{
    QJsonObject value;
    expect(workflowResponseFromJson(response, &value), "expected canonical typed workflow response");
    return value;
}
void statusIs(const QJsonObject& response, const char* status, const char* message)
{ expect(workflow(response).value("status") == QJsonValue(status), message); }
void refused(const QJsonObject& response, const char* message)
{
    const auto status = workflow(response).value("status").toString();
    expect(status == "rejected" || status == "stale_revision" || status == "superseded", message);
}

struct ConfirmationFixture {
    QTemporaryDir directory;
    RuntimeFixture runtime;
    std::shared_ptr<app::SplitTunnelSettings> shared = std::make_shared<app::SplitTunnelSettings>();
    std::unique_ptr<app::SplitTunnelController> split;
    PeerFixture frontend, runtimePeer{RuntimePeerRole::Runtime};
    std::unique_ptr<ClientControlServer> server;
    std::unique_ptr<ClientControlClient> client;
    ClientControlServer::PeerId peer{};
    unsigned sequence{}, admissions{};
    std::vector<QJsonObject> frontendRequests;

    ConfirmationFixture()
    {
        expect(directory.isValid(), "test-owned split settings root unavailable");
        app::SplitTunnelControllerOptions options;
        options.settingsFile = directory.filePath("split.ini");
        options.lookupHost = [](const QString&, QObject*, app::SplitTunnelControllerOptions::LookupCallback) -> int {
            throw std::runtime_error("confirmation fixture attempted a host lookup");
        };
        options.abortLookup = [](int) {};
        split = std::make_unique<app::SplitTunnelController>(shared, std::move(options));
        split->setPolicyAdmission([this](const agent::SplitTunnelPolicy&) { ++admissions; return QString{}; });
        admissions = 0; // initial full-tunnel reconciliation is fixture setup
        runtime.adapter = std::make_unique<A4RuntimeControlAdapter>(*runtime.controller,
            [this] { return runtime.state.ticket(); },
            [this](const std::string& id, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                ++runtime.native->receiptPreparations;
                RuntimeConnectionReceipt receipt{id, selectedBinding(), runtime.controller->runtimeNextRequestGeneration(),
                    runtime.controller->runtimeCoreGeneration(), 13U, "fixture-principal", "fixture-machine",
                    selectedBinding().route, "fixture-session"};
                const std::lock_guard lock(runtime.native->mutex);
                runtime.native->expected = receipt;
                return receipt;
            }, RuntimeCommandServices{.split = split.get()});
        server = std::make_unique<ClientControlServer>(*runtime.adapter, frontend.policy.principal, "boot-a10-confirmation");
        client = std::make_unique<ClientControlClient>(runtimePeer.verify(), frontend.policy.principal);
        const auto attached = server->attach(frontend.verify());
        expect(attached.has_value(), "actual broker refused held frontend");
        peer = *attached;
        expect(server->receive(peer, client->hello("hello-a10"), now()) == ControlError::None, "broker hello failed");
        expect(client->receive(server->takeOutput(peer)) == ControlError::None, "client hello failed");
    }
    static qint64 now() { return QDateTime::currentMSecsSinceEpoch(); }
    QJsonObject message(const QString& command, const QString& id, QJsonObject parameters = {})
    {
        auto object = request(command, id, runtime.snapshot().revision, std::move(parameters),
            QString("a10-request-%1").arg(++sequence));
        object.insert("deadline_unix_ms", static_cast<double>(now() + 4000));
        return object;
    }
    void enqueue(const QJsonObject& object)
    {
        const auto framed = client->request(object);
        expect(!framed.isEmpty(), "client refused a valid typed confirmation request");
        expect(server->receive(peer, framed, now()) == ControlError::None, "broker refused a valid typed confirmation request");
    }
    QJsonObject takeOne()
    {
        expect(server->dispatchOne(now()), "actual broker did not dispatch queued request");
        const auto framed = server->takeOutput(peer);
        const auto response = decode(framed);
        const auto accepted = client->receive(framed);
        expect(accepted == ControlError::None || response.value("ok") == QJsonValue(false),
            "frontend rejected broker response correlation or shape");
        return response;
    }
    QJsonObject transact(const QJsonObject& object) { enqueue(object); return takeOne(); }
    QJsonObject call(const QString& command, const QString& id = {}, QJsonObject parameters = {})
    { return transact(message(command, id, std::move(parameters))); }
    QJsonObject review(QJsonObject object)
    {
        object.insert("confirmation_review", true);
        const auto response = transact(object);
        statusIs(response, "confirmation_required", "effect review did not issue a typed confirmation challenge");
        const auto token = workflow(response).value("payload").toObject().value("confirmation_token").toString();
        expect(!token.isEmpty(), "explicit review did not issue an opaque token");
        return response;
    }
    QJsonObject withToken(QJsonObject object, const QJsonObject& reviewed)
    {
        object.insert("request_id", QString("a10-request-%1").arg(++sequence));
        object.remove("confirmation_review");
        object.insert("confirmation_token", workflow(reviewed).value("payload").toObject().value("confirmation_token"));
        return object;
    }
    bool draftIs(const QJsonObject& response, const QString& mode)
    {
        return workflow(response).value("payload").toObject().value("split").toObject()
            .value("sites_draft").toObject().value("sites_mode") == QJsonValue(mode);
    }
};

class ConfirmationChannel final : public cli::ControlChannel {
public:
    explicit ConfirmationChannel(ConfirmationFixture& fixture) : fixture_(fixture)
    {
        peer_ = fixture_.server->attach(fixture_.frontend.verify());
        expect(peer_.has_value(), "CLI held channel could not attach");
    }
    ~ConfirmationChannel() override { detach(); }
    std::shared_ptr<const AuthenticatedRuntimePeer> runtimePeer() const override { return fixture_.runtimePeer.verify(); }
    RuntimePrincipal principal() const override { return fixture_.frontend.policy.principal; }
    cli::ChannelExchange exchange(const QByteArray& frame, int timeout) override
    {
        expect(timeout > 0 && timeout <= 5000, "CLI confirmation ignored its transport bound");
        if (!peer_) return {{}, false, ControlError::AuthorizationRequired};
        if (!frame.isEmpty()) {
            // Preserve the exact original A5 bytes; metadata capture is only
            // for assertions and contains no synthetic private-input cases.
            fixture_.frontendRequests.push_back(decode(frame));
            const auto received = fixture_.server->receive(*peer_, frame, ConfirmationFixture::now());
            if (received != ControlError::None) return {{}, true, received};
        }
        while (fixture_.server->pendingCommands()) (void)fixture_.server->dispatchOne(ConfirmationFixture::now());
        return {fixture_.server->takeOutput(*peer_), !frame.isEmpty(), ControlError::None};
    }
    void detach() noexcept override
    { if (peer_) fixture_.server->detach(*peer_); peer_.reset(); }
private:
    ConfirmationFixture& fixture_;
    std::optional<ClientControlServer::PeerId> peer_;
};

void exactOneUseAndBackendEffect()
{
    ConfirmationFixture fixture;
    const auto original = fixture.split->runtimeDraftFingerprint();
    auto mode = fixture.message("split.sites.mode", "confirmed-mode", {{"mode", "bypass"}});
    const auto unconfirmed = fixture.transact(mode);
    statusIs(unconfirmed, "confirmation_required", "direct unconfirmed request bypassed confirmation");
    expect(!workflow(unconfirmed).value("payload").toObject().contains("confirmation_token") &&
        fixture.split->runtimeDraftFingerprint() == original && fixture.admissions == 0,
        "unconfirmed request issued authority or changed backend settings");
    mode.insert("request_id", "review-mode");
    const auto reviewed = fixture.review(mode);
    expect(fixture.split->runtimeDraftFingerprint() == original && fixture.admissions == 0,
        "review performed a backend effect");
    auto actual = fixture.withToken(mode, reviewed);
    const auto staged = fixture.transact(actual);
    statusIs(staged, "completed", "exact confirmed split draft was not staged");
    expect(fixture.draftIs(staged, "bypass") && !fixture.split->enabled() && fixture.admissions == 0,
        "confirmed draft did not use the real policy draft or prematurely applied routing");
    actual.insert("request_id", "replay-mode");
    refused(fixture.transact(actual), "one-use confirmation token replay was accepted");
    auto apply = fixture.message("split.sites.apply", "confirmed-apply");
    const auto applyReview = fixture.review(apply);
    const auto applied = fixture.transact(fixture.withToken(apply, applyReview));
    statusIs(applied, "completed", "confirmed split Apply did not execute");
    expect(fixture.split->enabled() && fixture.admissions > 0 && fixture.split->runtimeDraftFingerprint() != original,
        "completed Apply lacked actual admitted controller/settings effect");
    app::SplitTunnelControllerOptions reloadedOptions;
    reloadedOptions.settingsFile = fixture.directory.filePath("split.ini");
    reloadedOptions.lookupHost = [](const QString&, QObject*, app::SplitTunnelControllerOptions::LookupCallback) -> int {
        throw std::runtime_error("reloaded confirmation fixture attempted DNS");
    };
    reloadedOptions.abortLookup = [](int) {};
    app::SplitTunnelController reloaded(std::make_shared<app::SplitTunnelSettings>(), std::move(reloadedOptions));
    expect(reloaded.enabled(), "completed split Apply did not persist to its test-owned settings file");
}

void exactBindingAndStaleness()
{
    ConfirmationFixture fixture;
    auto mode = fixture.message("split.sites.mode", "bound-mode", {{"mode", "bypass"}});
    auto reviewed = fixture.review(mode);
    auto wrongTarget = fixture.withToken(mode, reviewed);
    wrongTarget.insert("parameters", QJsonObject{{"mode", "inverse"}});
    refused(fixture.transact(wrongTarget), "confirmation token authorized an altered target");
    auto wrongEffect = fixture.withToken(mode, reviewed);
    wrongEffect.insert("command", "split.apps.mode");
    refused(fixture.transact(wrongEffect), "confirmation token authorized an altered effect");
    expect(!fixture.split->enabled() && !fixture.split->applicationsEnabled() && fixture.admissions == 0,
        "altered confirmation request changed backend state");

    mode = fixture.message("split.sites.mode", "foreign-peer-mode", {{"mode", "bypass"}});
    reviewed = fixture.review(mode);
    PeerFixture otherFrontend;
    ++otherFrontend.facts->evidence.identity.processId;
    ++otherFrontend.facts->evidence.identity.creationTime;
    otherFrontend.held->observed = otherFrontend.facts->evidence.identity;
    const auto otherPeer = fixture.server->attach(otherFrontend.verify());
    expect(otherPeer.has_value(), "second same-principal held peer was refused");
    ClientControlClient otherClient(fixture.runtimePeer.verify(), fixture.frontend.policy.principal);
    expect(fixture.server->receive(*otherPeer, otherClient.hello("other-hello"), fixture.now()) == ControlError::None &&
        otherClient.receive(fixture.server->takeOutput(*otherPeer)) == ControlError::None, "second held peer hello failed");
    const auto stolen = fixture.withToken(mode, reviewed);
    expect(fixture.server->receive(*otherPeer, otherClient.request(stolen), fixture.now()) == ControlError::None &&
        fixture.server->dispatchOne(fixture.now()), "foreign-peer request did not reach authority check");
    const auto stolenFrame = fixture.server->takeOutput(*otherPeer);
    refused(decode(stolenFrame), "confirmation token was transferable to a different held peer");
    expect(otherClient.receive(stolenFrame) == ControlError::None, "foreign-peer refusal was not canonical");
    fixture.server->detach(*otherPeer);

    mode = fixture.message("split.sites.mode", "policy-stale-mode", {{"mode", "bypass"}});
    reviewed = fixture.review(mode);
    const auto fingerprint = fixture.split->runtimeDraftFingerprint();
    expect(fixture.split->requestExclusionsEnabled(true).isEmpty() &&
        fixture.split->runtimeDraftFingerprint() != fingerprint, "real controller did not change the reviewed policy fingerprint");
    const auto admissions = fixture.admissions;
    refused(fixture.transact(fixture.withToken(mode, reviewed)), "old confirmation survived a real controller/settings revision change");
    expect(fixture.admissions == admissions, "stale confirmation caused another backend admission");

    mode = fixture.message("split.sites.mode", "ledger-stale-mode", {{"mode", "off"}});
    reviewed = fixture.review(mode);
    const auto oldRevision = fixture.runtime.snapshot().revision;
    const auto stopped = fixture.call("disconnect", "advance-ledger");
    expect(stopped.value("ok").toBool() && fixture.runtime.snapshot().revision > oldRevision,
        "ordinary Stop did not advance the real A4 ledger");
    refused(fixture.transact(fixture.withToken(mode, reviewed)), "old confirmation survived an A4 revision change");

    auto invitation = fixture.message("local-networks.join", "private-bound");
    invitation.insert("transient_secret", "a10.synthetic.invitation.1");
    reviewed = fixture.review(invitation);
    auto changedPrivate = fixture.withToken(invitation, reviewed);
    changedPrivate.insert("transient_secret", "a10.synthetic.invitation.2");
    refused(fixture.transact(changedPrivate), "confirmation token did not bind the exact private input digest");
}

void stopPrecedesPendingConfirmation()
{
    ConfirmationFixture fixture;
    const auto started = fixture.call("connect", "modal-start");
    expect(started.value("ok").toBool(), "actual A4 Start was not accepted");
    waitUntil([&] { return fixture.runtime.native->connects > 0 && fixture.runtime.snapshot().desired.connected; },
        "inert lower connection did not begin under real desired intent");
    auto mode = fixture.message("split.sites.mode", "modal-mode", {{"mode", "bypass"}});
    const auto reviewed = fixture.review(mode);
    fixture.enqueue(fixture.withToken(mode, reviewed));
    fixture.enqueue(fixture.message("disconnect", "modal-stop"));
    const auto stopped = fixture.takeOne();
    expect(stopped.value("operation").toObject().value("command") == QJsonValue("disconnect") &&
        !fixture.runtime.snapshot().desired.connected, "ordinary Stop waited behind confirmation or failed to revoke desired intent");
    waitUntil([&] { return !fixture.runtime.native->protection; }, "ordinary Stop did not open the inert guard");
    refused(fixture.takeOne(), "a pending confirmation survived ordinary Stop");
    expect(!fixture.split->enabled(), "late confirmed workflow changed the stopped backend");
}

void cliConfirmedFlow()
{
    ConfirmationFixture fixture;
    cli::ControlClientOptions options;
    options.timeoutMilliseconds = 500;
    options.openChannel = [&fixture] { return std::make_unique<ConfirmationChannel>(fixture); };
    cli::CommandDispatcher dispatcher(options);
    const auto unconfirmed = cli::parseCommandLine({"split", "sites", "mode", "--mode", "bypass"});
    const auto denied = dispatcher.dispatch(unconfirmed);
    expect(denied.value("error_code") == QJsonValue("policy_denied") && fixture.frontendRequests.empty(),
        "CLI without --yes opened a channel or performed a confirmed effect");
    const auto confirmed = cli::parseCommandLine({"split", "sites", "mode", "--mode", "bypass", "--yes"});
    const auto result = dispatcher.dispatch(confirmed);
    statusIs(result, "completed", "CLI --yes did not perform owner-reviewed confirmed workflow");
    expect(fixture.draftIs(result, "bypass"), "CLI returned success without the real draft effect");
    std::vector<QJsonObject> mutations;
    for (const auto& request : fixture.frontendRequests)
        if (request.value("command") == QJsonValue("split.sites.mode")) mutations.push_back(request);
    expect(mutations.size() == 2 && mutations[0].value("confirmation_review") == QJsonValue(true) &&
        !mutations[0].contains("confirmation_token") && !mutations[1].contains("confirmation_review") &&
        !mutations[1].value("confirmation_token").toString().isEmpty() &&
        mutations[0].value("operation_id") == mutations[1].value("operation_id") &&
        mutations[0].value("expected_revision") == mutations[1].value("expected_revision") &&
        mutations[0].value("parameters") == mutations[1].value("parameters"),
        "CLI confirmation changed its exact effect/target/revision/operation between review and consumption");
}

void protocolAndTypedOutput()
{
    const QJsonObject value{{"status", "unavailable"}, {"reason", "engine_case_unavailable"},
        {"source", "app/SplitTunnelController.cpp::applyRuntimeDraft"}, {"revision", "18446744073709551615"},
        {"payload", QJsonObject{{"text", "sanitized log\nsecond line"}, {"key_id", "metadata-only"}}}};
    const auto canonical = workflowResponseEnvelope("workflow-output", "split.status", "boot-output",
        9007199254740993ULL, 18446744073709551615ULL, 2U, value);
    expect(!canonical.isEmpty() && workflowResponseFromJson(canonical) && cli::canonicalOutput(canonical) == canonical &&
        cli::outputExitCode(canonical) == 7 && cli::humanOutput(canonical).contains("engine_case_unavailable") &&
        cli::humanOutput(canonical).contains("SplitTunnelController.cpp"),
        "typed unavailable reason/source or exact uint64 coordinates were lost at CLI output");
    auto bad = canonical; bad.insert("raw_secret", "synthetic-canary");
    expect(!workflowResponseFromJson(bad), "workflow parser accepted an unknown envelope field");
    bad = canonical; bad.insert("revision", 1);
    expect(!workflowResponseFromJson(bad), "workflow parser accepted non-string revision");
    auto malformed = value; malformed.remove("source");
    expect(workflowResponseEnvelope("bad-source", "split.status", "boot-output", 0, 0, 0, malformed).isEmpty(),
        "typed unavailable omitted its source binding");
    malformed = value; malformed.insert("payload", QJsonObject{{"private_key", "synthetic-canary"}});
    expect(workflowResponseEnvelope("bad-private", "split.status", "boot-output", 0, 0, 0, malformed).isEmpty(),
        "workflow payload exposed a private named field");
    malformed = value; malformed.insert("payload", QJsonObject{{"text", QString(QChar(0x1b)) + "[31m"}});
    expect(workflowResponseEnvelope("bad-escape", "split.status", "boot-output", 0, 0, 0, malformed).isEmpty(),
        "workflow payload accepted terminal escape control bytes");

    ConfirmationFixture fixture;
    auto invalid = fixture.message("split.sites.mode", "invalid-confirmation", {{"mode", "bypass"}});
    invalid.insert("confirmation_review", false);
    expect(fixture.server->receive(fixture.peer, encodeControlFrame(invalid), fixture.now()) == ControlError::InvalidRequest,
        "wire accepted false confirmation review");
    invalid.insert("confirmation_review", true); invalid.insert("confirmation_token", "opaque-token");
    expect(fixture.server->receive(fixture.peer, encodeControlFrame(invalid), fixture.now()) == ControlError::InvalidRequest,
        "wire accepted simultaneous review and consumption");
    invalid.remove("confirmation_review"); invalid.insert("confirmation_token", "bad token with spaces");
    expect(fixture.server->receive(fixture.peer, encodeControlFrame(invalid), fixture.now()) == ControlError::InvalidRequest,
        "wire accepted malformed confirmation token");
    ControlRequest metadata; metadata.command = "split.sites.mode"; metadata.requestId = "safe-metadata";
    metadata.confirmationToken = "not-public-authority"; metadata.sensitiveInput = SensitiveInput("synthetic-private-canary");
    const auto safe = QJsonDocument(safeRequestMetadata(metadata)).toJson(QJsonDocument::Compact);
    expect(!safe.contains("not-public-authority") && !safe.contains("synthetic-private-canary") &&
        !safe.contains("confirmation"), "safe request metadata exposed confirmation or private input");
}
}

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    QTemporaryDir settings;
    if (!settings.isValid()) return 2;
    QCoreApplication::setOrganizationName("DevourA10Inert");
    QCoreApplication::setApplicationName("CliConfirmation");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
    try {
        expect(argc == 1 || (argc == 2 && std::string(argv[1]) == "confirmation-policy"),
            "exact A10 confirmation-policy selector required");
        exactOneUseAndBackendEffect();
        exactBindingAndStaleness();
        stopPrecedesPendingConfirmation();
        cliConfirmedFlow();
        protocolAndTypedOutput();
        runCliExportTests();
        std::cout << "PASS confirmation-policy (actual A3/A4/A5/controller/settings; native OS/network/console A12 NOT_EXECUTED)\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL " << error.what() << '\n';
        return 1;
    }
}
