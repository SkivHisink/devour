#include "../helpers/RuntimeControlFixture.h"
#include "app/SplitTunnelController.h"
#include "client_runtime/RuntimeCommands.h"
#include "client_runtime/RuntimeLanguagePreferences.h"
#include <QDateTime>
#include <QEvent>
#include <QJsonArray>
#include <QMetaObject>
#include <QSettings>
#include <QTemporaryDir>
#include <iostream>
#include <memory>
#include <utility>

namespace {
using namespace runtime_control_test;
using Status = RuntimeCommandStatus;
QJsonObject typed(const QJsonObject& response)
{
    QJsonObject result;
    expect(workflowResponseFromJson(response, &result), "safety test expected canonical workflow response");
    return result;
}
QString ownedFile(QTemporaryDir& directory, const char* leaf)
{
    expect(directory.isValid(), "runtime safety settings root unavailable");
    return directory.filePath(QString::fromLatin1(leaf));
}
app::SplitTunnelControllerOptions splitOptions(const QString& path)
{
    app::SplitTunnelControllerOptions options;
    options.settingsFile = path;
    options.lookupHost = [](const QString&, QObject*, app::SplitTunnelControllerOptions::LookupCallback) -> int {
        throw std::runtime_error("runtime safety test attempted DNS");
    };
    options.abortLookup = [](int) {};
    return options;
}
struct SafetyFixture {
    QTemporaryDir directory;
    RuntimeFixture runtime;
    QSettings settings;
    RuntimeLanguagePreferences language;
    std::shared_ptr<app::SplitTunnelSettings> shared = std::make_shared<app::SplitTunnelSettings>();
    app::SplitTunnelController split;
    PeerFixture frontend, runtimePeer{RuntimePeerRole::Runtime};
    std::unique_ptr<ClientControlServer> server;
    std::unique_ptr<ClientControlClient> client;
    ClientControlServer::PeerId peer{};
    unsigned sequence{};
    SafetyFixture()
        : settings(ownedFile(directory, "language.ini"), QSettings::IniFormat),
          language(settings, [this](const auto& work) { return runtime.state.ticket().run(work); }),
          split(shared, splitOptions(ownedFile(directory, "split.ini")))
    {
        expect(directory.isValid(), "runtime safety settings root unavailable");
        split.setPolicyAdmission([](const agent::SplitTunnelPolicy&) { return QString{}; });
        rebuildAdapter();
        server = std::make_unique<ClientControlServer>(*runtime.adapter, frontend.policy.principal, "boot-a10-safety");
        client = std::make_unique<ClientControlClient>(runtimePeer.verify(), frontend.policy.principal);
        const auto attached = server->attach(frontend.verify());
        expect(attached.has_value(), "runtime safety frontend did not attach"); peer = *attached;
        expect(server->receive(peer, client->hello("safety-hello"), now()) == ControlError::None &&
            client->receive(server->takeOutput(peer)) == ControlError::None, "runtime safety hello failed");
    }
    void rebuildAdapter()
    {
        runtime.adapter = std::make_unique<A4RuntimeControlAdapter>(*runtime.controller,
            [this] { return runtime.state.ticket(); },
            [this](const std::string& id, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                RuntimeConnectionReceipt receipt{id, selectedBinding(), runtime.controller->runtimeNextRequestGeneration(),
                    runtime.controller->runtimeCoreGeneration(), 13U, "fixture-principal", "fixture-machine",
                    selectedBinding().route, "fixture-session"};
                const std::lock_guard lock(runtime.native->mutex); runtime.native->expected = receipt; return receipt;
            }, RuntimeCommandServices{.split = &split, .language = &language});
    }
    static qint64 now() { return QDateTime::currentMSecsSinceEpoch(); }
    QJsonObject message(const QString& command, const QString& id = {}, QJsonObject parameters = {})
    {
        auto object = request(command, id, runtime.snapshot().revision, std::move(parameters),
            QString("safety-request-%1").arg(++sequence));
        object.insert("deadline_unix_ms", static_cast<double>(now() + 4000)); return object;
    }
    void enqueue(const QJsonObject& object)
    {
        const auto frame = client->request(object);
        expect(!frame.isEmpty() && server->receive(peer, frame, now()) == ControlError::None,
            "safety request failed syntax/queue admission");
    }
    QJsonObject transact(const QJsonObject& object)
    {
        enqueue(object); expect(server->dispatchOne(now()), "safety request was not dispatched");
        const auto frame = server->takeOutput(peer); const auto response = decode(frame);
        const auto accepted = client->receive(frame);
        expect(accepted == ControlError::None || response.value("ok") == QJsonValue(false),
            "safety broker reply correlation failed");
        return response;
    }
    QJsonObject call(const QString& command, const QString& id = {}, QJsonObject parameters = {})
    { return transact(message(command, id, std::move(parameters))); }
    QJsonObject review(QJsonObject request)
    {
        request.insert("confirmation_review", true);
        const auto response = transact(request);
        expect(typed(response).value("status") == QJsonValue("confirmation_required") &&
            !typed(response).value("payload").toObject().value("confirmation_token").toString().isEmpty(),
            "safety review did not issue exact grant");
        return response;
    }
    QJsonObject consume(QJsonObject request, const QJsonObject& review)
    {
        request.insert("request_id", QString("safety-request-%1").arg(++sequence));
        request.remove("confirmation_review");
        request.insert("confirmation_token", typed(review).value("payload").toObject().value("confirmation_token"));
        return transact(request);
    }
    void stage(const QString& id, const QString& mode)
    {
        const auto request = message("split.sites.mode", id, {{"mode", mode}});
        const auto reviewResult = review(request);
        expect(typed(consume(request, reviewResult)).value("status") == QJsonValue("completed"),
            "safety fixture could not stage real policy draft");
    }
};

void refusedStopHasNoWorkflowEffects()
{
    SafetyFixture fixture;
    fixture.stage("stale-draft", "bypass");
    auto apply = fixture.message("split.sites.apply", "stale-draft-apply");
    const auto grant = fixture.review(apply);
    auto staleStop = fixture.message("disconnect", "stale-stop");
    expect(fixture.runtime.snapshot().revision > 0, "stale Stop fixture did not advance A4 revision");
    staleStop.insert("expected_revision", QString::number(fixture.runtime.snapshot().revision - 1U));
    const auto stale = fixture.transact(staleStop);
    expect(stale.value("error_code") == QJsonValue("revision_conflict"), "stale Stop did not preserve original A4 refusal");
    expect(typed(fixture.consume(apply, grant)).value("status") == QJsonValue("completed") && fixture.split.enabled(),
        "stale Stop cleared a valid grant or policy draft despite CAS refusal");

    fixture.stage("cancel-draft", "off");
    apply = fixture.message("split.sites.apply", "cancel-draft-apply");
    const auto cancelGrant = fixture.review(apply);
    const auto badCancel = fixture.call("operation.cancel", "wrong-target-cancel", {{"operation_id", "another-start"}});
    expect(badCancel.value("error_code") == QJsonValue("revoked"), "wrong-target Cancel did not retain exact A4 refusal");
    expect(typed(fixture.consume(apply, cancelGrant)).value("status") == QJsonValue("completed") && !fixture.split.enabled(),
        "wrong-target Cancel cleared another workflow's grant/draft");

    const auto stop = fixture.message("disconnect", "replayed-owner-stop");
    expect(fixture.transact(stop).value("ok").toBool(), "initial owner Stop did not commit");
    fixture.stage("replay-draft", "bypass");
    apply = fixture.message("split.sites.apply", "replay-draft-apply");
    const auto replayGrant = fixture.review(apply);
    auto replay = stop; replay.insert("request_id", "replayed-stop-request");
    expect(fixture.transact(replay).value("ok").toBool(), "same-ID Stop did not retain A4 replay semantics");
    expect(typed(fixture.consume(apply, replayGrant)).value("status") == QJsonValue("completed") && fixture.split.enabled(),
        "same-ID Stop replay acquired new workflow revocation effects");
}

void boundedRealLanguageHistory()
{
    SafetyFixture fixture;
    for (unsigned index = 0; index < 150U; ++index) {
        const auto response = fixture.call("language", QString("safety-language-%1").arg(index),
            {{"language", index % 2U ? "ru" : "en"}});
        expect(typed(response).value("status") == QJsonValue("completed"), "real admitted language mutation did not complete");
    }
    const auto state = fixture.runtime.snapshot();
    expect(state.operations.size() <= RuntimeOperationRetention && fixture.language.snapshot().revision == 150U &&
        fixture.language.snapshot().language == "ru", "real language/settings effects or bounded durable ledger were lost");
    const auto response = fixture.call("status"); ClientSnapshot snapshot;
    expect(response.value("ok").toBool() && snapshotFromJson(response.value("snapshot").toObject(), &snapshot) &&
        snapshot.pendingOperations.size() <= MaximumPendingOperations,
        "150 completed workflows made the public status snapshot unbounded or invalid");
    expect(!fixture.runtime.adapter->workflows().handlesOperation("safety-language-1"),
        "process result history retained an operation already evicted from the bounded durable ledger");
}

void capturedReceiptOwnerCannotRefresh()
{
    RuntimeFixture fixture;
    bool revoked{};
    const auto captured = fixture.state.ticket();
    const auto writes = fixture.state.storage->writes;
    RuntimeCommands commands(*fixture.controller, [&] { return fixture.state.ticket(); },
        [&](const std::string& id, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
            fixture.state.owner.host->revoke(); revoked = true;
            RuntimeConnectionReceipt receipt{id, selectedBinding(), fixture.controller->runtimeNextRequestGeneration(),
                fixture.controller->runtimeCoreGeneration(), 13U, "fixture-principal", "fixture-machine",
                selectedBinding().route, "fixture-session"};
            const std::lock_guard lock(fixture.native->mutex); fixture.native->expected = receipt; return receipt;
        });
    const auto result = commands.execute({.command = "protocol.select", .operationId = "captured-receipt-owner",
        .expectedRevision = fixture.snapshot().revision, .parameters = {{"protocol", "wireguard"}},
        .peerBinding = "receipt-peer", .deadlineUnixMs = SafetyFixture::now() + 4000});
    const auto fresh = fixture.state.ticket();
    expect(revoked && !captured.run([] {}) && fresh.run([] {}) && fresh.epoch() > captured.epoch(),
        "receipt callback did not produce the intended revoked-captured/fresh-successor owner case");
    expect(!result.accepted() && fixture.native->connects == 0U && !fixture.native->protection &&
        fixture.state.storage->writes == writes, "queued route request borrowed a successor ticket after receipt preparation revoked its owner");
}

void directAndQueuedA4ReceiptOwnerCannotRefresh()
{
    for (const bool broker : {false, true}) {
        RuntimeFixture fixture;
        const auto captured = fixture.state.ticket();
        const auto writes = fixture.state.storage->writes;
        bool revoked = false;
        unsigned preparations = 0;
        fixture.adapter = std::make_unique<A4RuntimeControlAdapter>(*fixture.controller,
            [&] { return fixture.state.ticket(); },
            [&](const std::string& id, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                ++preparations;
                // Reentrant observation revokes the original captured ticket;
                // its source can immediately return a fresh live successor.
                fixture.state.owner.host->revoke(); revoked = true;
                RuntimeConnectionReceipt receipt{id, selectedBinding(), fixture.controller->runtimeNextRequestGeneration(),
                    fixture.controller->runtimeCoreGeneration(), 13U, "fixture-principal", "fixture-machine",
                    selectedBinding().route, "fixture-session"};
                const std::lock_guard lock(fixture.native->mutex);
                fixture.native->expected = receipt;
                return receipt;
            });
        const auto revision = fixture.snapshot().revision;
        if (!broker) {
            ControlRequest start;
            start.command = "connect"; start.operationId = "a4-direct-captured";
            start.expectedRevision = revision;
            const auto result = fixture.adapter->dispatch(start);
            expect(!result.accepted() && result.error == RuntimeStateError::AdmissionDenied,
                "ordinary A4 direct Connect borrowed a fresh owner after its receipt callback revoked the captured ticket");
        } else {
            PeerFixture frontend, runtimePeer{RuntimePeerRole::Runtime};
            ClientControlServer server(*fixture.adapter, frontend.policy.principal, "boot-a4-captured");
            ClientControlClient client(runtimePeer.verify(), frontend.policy.principal);
            const auto peer = server.attach(frontend.verify());
            expect(peer.has_value(), "captured A4 broker peer did not attach");
            expect(server.receive(*peer, client.hello("hello-a4-captured"), SafetyFixture::now()) == ControlError::None &&
                client.receive(server.takeOutput(*peer)) == ControlError::None, "captured A4 broker hello failed");
            auto object = runtime_control_test::request("connect", "a4-broker-captured", revision, {}, "a4-broker-start");
            object.insert("deadline_unix_ms", static_cast<double>(SafetyFixture::now() + 4000));
            expect(server.receive(*peer, client.request(object), SafetyFixture::now()) == ControlError::None &&
                server.dispatchOne(SafetyFixture::now()), "ordinary A4 broker Connect was not admitted to its queue");
            const auto frame = server.takeOutput(*peer); const auto response = decode(frame);
            expect(response.value("error_code") == QJsonValue("admission_denied") &&
                client.receive(frame) == ControlError::AdmissionDenied,
                "ordinary broker Connect failed to preserve its original queued ticket across receipt reentrancy");
        }
        const auto fresh = fixture.state.ticket();
        expect(revoked && preparations == 1U && !captured.run([] {}) && fresh.run([] {}) && fresh.epoch() > captured.epoch() &&
            fixture.native->connects == 0U && !fixture.native->protection && fixture.state.storage->writes == writes,
            "ordinary direct/broker Connect performed Start or storage writes under the successor owner");
    }
    {
        RuntimeFixture fixture;
        const auto captured = fixture.state.ticket();
        const auto writes = fixture.state.storage->writes;
        unsigned preparations = 0;
        fixture.adapter = std::make_unique<A4RuntimeControlAdapter>(*fixture.controller,
            [&] { return fixture.state.ticket(); },
            [&](const std::string&, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                ++preparations; return {};
            });
        PeerFixture frontend, runtimePeer{RuntimePeerRole::Runtime};
        ClientControlServer server(*fixture.adapter, frontend.policy.principal, "boot-a4-queued-owner");
        ClientControlClient client(runtimePeer.verify(), frontend.policy.principal);
        const auto peer = server.attach(frontend.verify());
        expect(peer.has_value(), "queued A4 owner peer did not attach");
        expect(server.receive(*peer, client.hello("hello-a4-queued-owner"), SafetyFixture::now()) == ControlError::None &&
            client.receive(server.takeOutput(*peer)) == ControlError::None, "queued A4 owner hello failed");
        auto object = runtime_control_test::request("connect", "a4-queued-old-ticket", fixture.snapshot().revision, {}, "a4-queued-start");
        object.insert("deadline_unix_ms", static_cast<double>(SafetyFixture::now() + 4000));
        expect(server.receive(*peer, client.request(object), SafetyFixture::now()) == ControlError::None,
            "queued A4 owner request was not accepted before revocation");
        fixture.state.owner.host->revoke();
        const auto fresh = fixture.state.ticket();
        expect(!captured.run([] {}) && fresh.run([] {}) && fresh.epoch() > captured.epoch(),
            "queued A4 owner fixture failed to provide a fresh successor ticket");
        expect(server.dispatchOne(SafetyFixture::now()), "queued revoked A4 request was not consumed");
        const auto frame = server.takeOutput(*peer); const auto response = decode(frame);
        expect(response.value("error_code") == QJsonValue("admission_denied") && client.receive(frame) == ControlError::AdmissionDenied &&
            preparations == 0U && fixture.native->connects == 0U && !fixture.native->protection && fixture.state.storage->writes == writes,
            "broker refreshed a previously queued A4 request into successor receipt/Start authority");
    }
}


// Existing RuntimeControlFixture.h supplies the real A3/A4 controller/storage,
// mutex and inert native transport types. No product process or OS/network call.
struct PublicationProtectionBackend {
    std::mutex mutex;
    agent::ProtectionSnapshot snapshot;
    unsigned calls{};
    PublicationProtectionBackend() {
        snapshot.available = true;
        snapshot.mode = agent::protection::ProtectionMode::Normal;
        snapshot.phase = agent::protection::ProtectionPhase::OnlineProtected;
        snapshot.generation.value = 11U;
        snapshot.generation.machineSessionId.fill(31U);
        snapshot.capabilities = {.status=true, .mode=true, .normalPause=true, .strictPause=false,
            .ownerReattach=true, .guardedEngineAvailable=true};
        snapshot.observed = agent::ProtectionObservation::Protected;
        snapshot.error = agent::protection::ProtectionError::None;
    }
    agent::ProtectionSnapshot status() {
        const std::lock_guard lock(mutex); return snapshot;
    }
    agent::ProtectionSnapshot mutate(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, const std::string& key) {
        const std::lock_guard lock(mutex);
        ++calls;
        if (key.empty() || operation != agent::ProtectionOperation::SetMode ||
            !agent::validProtectionMutation(operation, mutation)) {
            auto refused = snapshot; refused.error = agent::protection::ProtectionError::CodecInvalid; return refused;
        }
        if (mutation.expected != snapshot.generation) {
            auto refused = snapshot; refused.error = agent::protection::ProtectionError::StaleGeneration; return refused;
        }
        ++snapshot.generation.value;
        snapshot.mode = mutation.mode;
        snapshot.phase = agent::protection::ProtectionPhase::OnlineProtected;
        snapshot.observed = agent::ProtectionObservation::Protected;
        snapshot.error = agent::protection::ProtectionError::None;
        return snapshot;
    }
    unsigned count() { const std::lock_guard lock(mutex); return calls; }
};
class PublicationProtectionLifecycle final : public app::IClientLifecycleRuntime {
public:
    explicit PublicationProtectionLifecycle(std::shared_ptr<PublicationProtectionBackend> backend)
        : backend_(std::move(backend)) {}
    app::ClientLifecycleSnapshot bootstrap() override {
        const auto binding = selectedBinding();
        return {.state=client::EnrollmentState::EnrolledOnline,
            .connectionProfile=agent::LocalAgentVpnProfileBinding{binding.profileId,binding.deviceId,binding.manifestVersion},
            .connectionCandidates={{.id=binding.route,.entryCode="enx_01",.protocol=binding.protocol,.priority=0}},
            .connectionPolicy=failover::FailoverPolicy{},
            .profileRefreshAfter=std::chrono::system_clock::now()+1h,.profileReady=true};
    }
    agent::ProtectionSnapshot protectionStatus() override { return backend_->status(); }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, const std::string& key) override {
        return backend_->mutate(operation, mutation, key);
    }
private:
    std::shared_ptr<PublicationProtectionBackend> backend_;
};
void failedAsyncWorkflowPublicationStaysUnknown()
{
    runtime_state_test::StateFixture state;
    const auto native = std::make_shared<NativeObservation>();
    const auto backend = std::make_shared<PublicationProtectionBackend>();
    const auto steadyNow = std::chrono::steady_clock::time_point(1000s);
    std::unique_ptr<app::ClientOrchestrator> controller;
    expect(state.ticket().run([&] {
        controller = std::make_unique<app::ClientOrchestrator>(
            [backend] { return std::make_unique<PublicationProtectionLifecycle>(backend); },
            [native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(native); }, persistence());
        controller->setForeignVpnSourceForTesting([] { return QString{}; });
        controller->configureRuntimeIntent(state.admission, [&] { return state.ticket(); });
        controller->configureProtectionController({.steadyNow=[steadyNow] { return steadyNow; }});
    }), "async publication fixture lacked actual A3 composition admission");
    controller->startClientLifecycle(false);
    waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); },
        "async publication lifecycle did not become ready");
    auto* protection = qobject_cast<app::ProtectionController*>(controller->protectionController());
    expect(protection != nullptr, "actual protection controller was not composed");
    controller->refreshProtectionStatus();
    waitUntil([&] { return protection->available() && protection->strictModeAllowed(); },
        "async publication protection admission did not become available");
    RuntimeCommands commands(*controller, [&] { return state.ticket(); },
        [](const std::string&, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> { return {}; });
    RuntimeCommandRequest request{.command="protection.mode", .operationId="publication-protection",
        .expectedRevision=state.admission->snapshot(state.ticket()).state.revision,
        .parameters={{"mode","strict"}}, .confirmationReview=true,
        .peerBinding="publication-held-peer", .deadlineUnixMs=SafetyFixture::now()+4000};
    const auto reviewed = commands.execute(request);
    expect(reviewed.status == RuntimeCommandStatus::ConfirmationRequired,
        "async publication protection review did not issue its exact grant");
    request.confirmationReview = false;
    request.confirmationToken = reviewed.payload.value("confirmation_token").toString();
    const auto pending = commands.execute(request);
    expect(pending.status == RuntimeCommandStatus::Pending && !pending.payload.value("policy_operation_id").toString().isEmpty(),
        "protection workflow did not return an exact asynchronous mutation identity");
    const auto queued = state.admission->snapshot(state.ticket());
    const auto* queuedOperation = findRuntimeOperation(queued.state, "publication-protection");
    expect(queued.loaded() && queuedOperation && queuedOperation->token.kind == RuntimeOperationKind::Workflow &&
        queuedOperation->phase == RuntimeOperationPhase::Queued,
        "asynchronous protection effect did not retain its actual queued durable parent");
    const auto desired = queued.state.desired;
    // The backend worker can finish, but the exact controller reply is queued
    // on this owner thread. Fail only its later terminal journal publication.
    state.storage->failWrite = true;
    struct RestoreFailure { bool& flag; ~RestoreFailure() { flag=false; } } restore{state.storage->failWrite};
    waitUntil([&] {
        const auto outcome = protection->lastMutationOutcome();
        return outcome && outcome->idempotencyKey == pending.payload.value("policy_operation_id").toString() &&
            outcome->operation == agent::ProtectionOperation::SetMode &&
            outcome->snapshot.mode == agent::protection::ProtectionMode::Strict && !protection->busy();
    }, "exact asynchronous protection reply was not delivered");
    expect(backend->count() == 1U && backend->status().mode == agent::protection::ProtectionMode::Strict,
        "publication failure test lacked exactly one real available protection backend effect");
    const auto failed = commands.query("publication-protection");
    expect(failed.status == RuntimeCommandStatus::OutcomeUnknown,
        "failed terminal journal publication was reported completed");
    const auto unknown = state.admission->snapshot(state.ticket());
    const auto* unknownOperation = findRuntimeOperation(unknown.state, "publication-protection");
    expect(unknown.loaded() && unknownOperation && unknownOperation->phase == RuntimeOperationPhase::OutcomeUnknown &&
        unknown.state.desired == desired,
        "failed publication did not latch exact unknown parent or changed desired intent");
    const auto writes = state.storage->writes;
    const auto attempts = state.storage->writeAttempts;
    state.storage->failWrite = false;
    // Old code re-runs exact module completion here, drops the failed token,
    // skips durable publication and falsely upgrades the workflow to Completed.
    for (unsigned query = 0; query < 3U; ++query) {
        const auto again = commands.query("publication-protection");
        expect(again.status == RuntimeCommandStatus::OutcomeUnknown && backend->count() == 1U &&
            state.storage->writes == writes && state.storage->writeAttempts == attempts,
            "a later query upgraded failed publication or repeated backend/journal effects");
    }
}


void pendingProtectionRetainsOriginalOwnerTicket()
{
    runtime_state_test::StateFixture state;
    const auto native = std::make_shared<NativeObservation>();
    const auto backend = std::make_shared<PublicationProtectionBackend>();
    const auto steadyNow = std::chrono::steady_clock::time_point(1000s);
    std::unique_ptr<app::ClientOrchestrator> controller;
    expect(state.ticket().run([&] {
        controller = std::make_unique<app::ClientOrchestrator>(
            [backend] { return std::make_unique<PublicationProtectionLifecycle>(backend); },
            [native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(native); }, persistence());
        controller->setForeignVpnSourceForTesting([] { return QString{}; });
        controller->configureRuntimeIntent(state.admission, [&] { return state.ticket(); });
        controller->configureProtectionController({.steadyNow=[steadyNow] { return steadyNow; }});
    }), "pending-owner fixture lacked actual A3 composition admission");
    controller->startClientLifecycle(false);
    waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); },
        "pending-owner lifecycle did not become ready");
    auto* protection = qobject_cast<app::ProtectionController*>(controller->protectionController());
    expect(protection != nullptr, "pending-owner actual protection controller absent");
    controller->refreshProtectionStatus();
    waitUntil([&] { return protection->available() && protection->strictModeAllowed(); },
        "pending-owner protection admission did not become available");
    RuntimeCommands commands(*controller, [&] { return state.ticket(); },
        [](const std::string&, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> { return {}; });
    RuntimeCommandRequest request{.command="protection.mode", .operationId="pending-protection-owner",
        .expectedRevision=state.admission->snapshot(state.ticket()).state.revision,
        .parameters={{"mode","strict"}}, .confirmationReview=true,
        .peerBinding="pending-owner-held-peer", .deadlineUnixMs=SafetyFixture::now()+4000};
    const auto reviewed = commands.execute(request);
    expect(reviewed.status == RuntimeCommandStatus::ConfirmationRequired, "pending-owner review failed");
    request.confirmationReview = false; request.confirmationToken = reviewed.payload.value("confirmation_token").toString();
    const auto pending = commands.execute(request);
    expect(pending.status == RuntimeCommandStatus::Pending, "pending-owner mutation was not actually asynchronous");
    const auto captured = state.ticket();
    const auto writes = state.storage->writes; const auto attempts = state.storage->writeAttempts;
    state.owner.host->revoke();
    const auto fresh = state.ticket();
    expect(!captured.run([] {}) && fresh.run([] {}) && fresh.epoch() > captured.epoch(),
        "pending-owner fixture did not separate original ticket from fresh successor");
    waitUntil([&] {
        const auto outcome = protection->lastMutationOutcome();
        return outcome && outcome->idempotencyKey == pending.payload.value("policy_operation_id").toString() &&
            outcome->snapshot.mode == agent::protection::ProtectionMode::Strict && !protection->busy();
    }, "pending-owner exact lower protection receipt was not delivered");
    expect(backend->count() == 1U, "pending-owner fixture lacked its one original admitted backend effect");
    for (unsigned query = 0; query < 3U; ++query) {
        const auto observed = commands.query("pending-protection-owner");
        expect(!observed.accepted() && backend->count() == 1U && state.storage->writes == writes &&
            state.storage->writeAttempts == attempts && native->connects == 0U,
            "delayed workflow completion borrowed fresh successor authority for publication or effects");
    }
}


void queuedCallbackLifetime()
{
    SafetyFixture fixture;
    // Post the actual queued RuntimeCommands signal callbacks before destroying
    // their adapter. The sender/runtime remains alive across reconstruction.
    expect(QMetaObject::invokeMethod(fixture.runtime.controller.get(), "clientLifecycleChanged", Qt::DirectConnection) &&
        QMetaObject::invokeMethod(fixture.runtime.controller.get(), "clientLifecycleChanged", Qt::DirectConnection),
        "could not post actual workflow completion callbacks");
    const auto writes = fixture.runtime.state.storage->writes;
    const auto connects = fixture.runtime.native->connects.load();
    fixture.client.reset(); fixture.server.reset(); fixture.runtime.adapter.reset();
    fixture.rebuildAdapter();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    expect(fixture.runtime.state.storage->writes == writes && fixture.runtime.native->connects == connects &&
        !fixture.runtime.adapter->workflows().snapshot().isEmpty(),
        "destroyed queued workflow callback affected its replacement or surviving runtime");
}

void swappedQueryTargetRefused()
{
    SafetyFixture fixture;
    expect(typed(fixture.call("language", "exact-query-target", {{"language", "ru"}})).value("status") == QJsonValue("completed"),
        "workflow query target setup failed");
    fixture.enqueue(fixture.message("operation.status", {}, {{"operation_id", "exact-query-target"}}));
    expect(fixture.server->dispatchOne(fixture.now()), "workflow operation query did not dispatch");
    auto response = decode(fixture.server->takeOutput(fixture.peer));
    auto value = typed(response); auto payload = value.value("payload").toObject();
    expect(payload.value("operation_id") == QJsonValue("exact-query-target"), "broker omitted exact workflow query target");
    payload.insert("operation_id", "different-operation"); value.insert("payload", payload); response.insert("workflow", value);
    expect(fixture.client->receive(encodeControlFrame(response)) == ControlError::InvalidEnvelope,
        "workflow operation.status accepted another target under the requested correlation ID");
}

void changedConfirmationDuringJournalAdmission()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "admission-race settings root unavailable");
    runtime_state_test::StateFixture state;
    std::function<void()> admissionHook;
    state.admission = std::make_shared<OperationAdmission>(state.transaction, [&] { if (admissionHook) admissionHook(); });
    const auto native = std::make_shared<NativeObservation>();
    auto controller = std::make_unique<app::ClientOrchestrator>(
        [native] { return std::make_unique<FixtureLifecycle>(native); },
        [native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(native); }, persistence());
    controller->setForeignVpnSourceForTesting([] { return QString{}; });
    controller->configureRuntimeIntent(state.admission, [&] { return state.ticket(); }, [native] { return native->receipt(); });
    controller->startClientLifecycle(false);
    waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); }, "admission-race lifecycle unavailable");
    app::SplitTunnelController split(std::make_shared<app::SplitTunnelSettings>(), splitOptions(directory.filePath("split.ini")));
    split.setPolicyAdmission([](const agent::SplitTunnelPolicy&) { return QString{}; });
    RuntimeCommands commands(*controller, [&] { return state.ticket(); },
        [](const std::string&, const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> { return {}; }, {.split = &split});
    RuntimeCommandRequest request{.command = "split.sites.mode", .operationId = "changed-during-admission",
        .expectedRevision = state.admission->snapshot(state.ticket()).state.revision, .parameters = {{"mode", "off"}},
        .confirmationReview = true, .peerBinding = "journal-race-peer", .deadlineUnixMs = SafetyFixture::now() + 4000};
    const auto reviewed = commands.execute(request);
    expect(reviewed.status == Status::ConfirmationRequired, "admission-race review did not issue a token");
    request.confirmationReview = false; request.confirmationToken = reviewed.payload.value("confirmation_token").toString();
    unsigned attempts{}; bool changed{};
    admissionHook = [&] {
        // First attempt is the execute preflight snapshot; second is the real
        // beginWorkflow owner admission, after the semantic token was checked.
        if (++attempts == 2U) { changed = true; expect(split.requestExclusionsEnabled(true).isEmpty(), "semantic race setup failed"); }
    };
    const auto result = commands.execute(request); admissionHook = {};
    const auto policy = commands.snapshot().value("policy").toObject().value("split").toObject();
    expect(changed && attempts >= 2U && split.enabled() && !result.accepted() && !policy.contains("sites_draft"),
        "confirmed workflow dispatched after journal admission changed its exact reviewed policy fingerprint");
}
}

void runRuntimeCommandSafetyTests()
{
    refusedStopHasNoWorkflowEffects();
    boundedRealLanguageHistory();
    capturedReceiptOwnerCannotRefresh();
    directAndQueuedA4ReceiptOwnerCannotRefresh();
    failedAsyncWorkflowPublicationStaysUnknown();
    pendingProtectionRetainsOriginalOwnerTicket();
    queuedCallbackLifetime();
    swappedQueryTargetRefused();
    changedConfirmationDuringJournalAdmission();
    std::cout << "CHECK stale/replayed Stop has no new effects; bounded real workflow history; captured owner/confirmation admission fence; exact query target; queued callback lifetime\n";
}
