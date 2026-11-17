#pragma once

#include "client_runtime/ClientOrchestrator.h"
#include "control/ClientControlClient.h"
#include "control/ClientControlServer.h"
#include "control/windows/WindowsRuntimePeerVerifier.h"
#include "../unit/RuntimeStateTestFixture.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QJsonObject>
#include <QThread>
#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>

namespace runtime_control_test {
using namespace devour;
using namespace devour::control;
using namespace devour::client_runtime;
using runtime_test::expect;
using namespace std::chrono_literals;

inline void waitUntil(const std::function<bool()>& predicate,const char* message)
{
    QElapsedTimer deadline;
    deadline.start();
    while (!predicate() && deadline.elapsed()<5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents,10);
        QThread::msleep(1);
    }
    expect(predicate(),message);
}

// Contract-only held process and installed-image facts. No token, pipe, native
// process handle, protected installed file or ACL is acquired by this fixture.
struct HeldPeer final : RuntimePeerLifetime {
    std::optional<RuntimeIdentity> observed;
    std::optional<RuntimeIdentity> observe() const noexcept override { return observed; }
};
struct PeerFacts final : ContractRuntimePeerFactsProvider {
    RuntimePeerEvidence evidence;
    std::optional<RuntimePeerEvidence> capture(std::uintptr_t pipe,RuntimePeerRole) const override
    { return pipe==7U ? std::optional(evidence) : std::nullopt; }
};
struct PeerFixture {
    RuntimeEndpointPolicy policy;
    std::shared_ptr<HeldPeer> held=std::make_shared<HeldPeer>();
    std::shared_ptr<PeerFacts> facts=std::make_shared<PeerFacts>();
    explicit PeerFixture(RuntimePeerRole role=RuntimePeerRole::Frontend)
    {
        policy.principal={"S-1-5-21-100-200-300-1001",1234567U,2U};
        policy.pipeName=runtimePipeName(policy.principal);
        auto& e=facts->evidence;
        e.identity={42U,999999U,policy.principal.sid,policy.principal.logonId,2U,role,
            role==RuntimePeerRole::Runtime ? "C:\\Program Files\\Devour\\devour-clientd.exe" :
                "C:\\Program Files\\Devour\\devour-cli.exe",std::string(64U,'a'),"0.4.43.0"};
        e.protectedReceipt={role,e.identity.imagePath,e.identity.imageSha256,e.identity.imageVersion};
        held->observed=e.identity;
        e.lifetime=held;e.endpointName=policy.pipeName;
        e.localEndpoint=e.firstInstance=e.sidAndSystemAcl=true;
        e.protectedInstalledImage=e.protectedReceiptFile=true;
    }
    std::shared_ptr<const AuthenticatedRuntimePeer> verify() const
    {
        auto peer=WindowsRuntimePeerVerifier::forContractTests(policy,facts).verify(7U,facts->evidence.identity.role);
        expect(peer && peer->current() && peer->contractOnly(),"contract-only held peer refused or claimed native proof");
        return peer;
    }
};

inline RuntimeConnectionBinding selectedBinding()
{
    return {"default","11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222",
        42U,"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","wg_adaptive"};
}
struct NativeObservation {
    enum class Proof { Exact, GenericOnline, WrongOperation };
    Proof proof{Proof::Exact};
    std::atomic<unsigned> connects{},disconnects{},cancels{},bootstraps{},receiptPreparations{};
    std::atomic<bool> protection{},entered{},cancelled{};
    bool waitForStop{};
    std::function<void()> beforeConnect;
    std::function<void(RuntimeConnectionReceipt&)> mutateReceipt;
    std::mutex mutex;
    std::optional<RuntimeConnectionReceipt> expected,observed;
    std::optional<RuntimeConnectionReceipt> receipt()
    { const std::lock_guard lock(mutex);return observed; }
};
class FixtureLifecycle final : public app::IClientLifecycleRuntime {
public:
    explicit FixtureLifecycle(std::shared_ptr<NativeObservation> value):value_(std::move(value)) {}
    app::ClientLifecycleSnapshot bootstrap() override
    {
        ++value_->bootstraps;
        const auto b=selectedBinding();
        return {.state=client::EnrollmentState::EnrolledOnline,
            .connectionProfile=agent::LocalAgentVpnProfileBinding{b.profileId,b.deviceId,b.manifestVersion},
            .connectionCandidates={{.id=b.route,.entryCode="enx_01",.protocol=b.protocol,.priority=0}},
            .connectionPolicy=failover::FailoverPolicy{},
            .profileRefreshAfter=std::chrono::system_clock::now()+1h,.profileReady=true};
    }
private:
    std::shared_ptr<NativeObservation> value_;
};
class FixtureNative final : public failover::IVpnAgent,public agent::ILocalAgentSessionControl {
public:
    explicit FixtureNative(std::shared_ptr<NativeObservation> value):value_(std::move(value)) {}
    void enableKillSwitch() override { value_->protection=true; }
    void disableKillSwitch() override { value_->protection=false; }
    bool isKillSwitchEnabled() const override { return value_->protection; }
    failover::AgentConnectResult connect(const failover::Candidate& candidate) override
    {
        ++value_->connects;value_->entered=true;
        if (value_->beforeConnect) value_->beforeConnect();
        if (value_->waitForStop) {
            const auto deadline=std::chrono::steady_clock::now()+3s;
            while (!value_->cancelled && std::chrono::steady_clock::now()<deadline) QThread::msleep(1);
        }
        value_->entered=false;
        if (value_->cancelled) return failover::AgentConnectResult::failure("cancelled");
        const std::lock_guard lock(value_->mutex);
        if (value_->proof!=NativeObservation::Proof::GenericOnline) {
            value_->observed=value_->expected;
            if (value_->observed) {
                value_->observed->selectionId=candidate.id;
                if (value_->proof==NativeObservation::Proof::WrongOperation)
                    value_->observed->operationId="another-operation";
                if (value_->mutateReceipt) value_->mutateReceipt(*value_->observed);
            }
        }
        return failover::AgentConnectResult::success();
    }
    void disconnect() override { ++value_->disconnects; }
    failover::HealthSnapshot health() override { return failover::HealthSnapshot::online(); }
    void cancelPendingConnect() noexcept override { ++value_->cancels;value_->cancelled=true; }
    bool adoptServiceSession(const agent::LocalAgentSessionResult&,const std::vector<failover::Candidate>&) override
    { return false; }
private:
    std::shared_ptr<NativeObservation> value_;
};
class FixtureLease final : public failover::IFailoverControllerLease {
public:
    failover::FailoverControllerLeaseStatus tryAcquire() noexcept override
    { return failover::FailoverControllerLeaseStatus::Acquired; }
    failover::FailoverControllerLeaseStatus status() const noexcept override
    { return failover::FailoverControllerLeaseStatus::Acquired; }
};
class FixtureScope final : public failover::INetworkScopeProvider {
public:
    failover::NetworkScopeResult currentScope() override
    { return {.status=failover::NetworkScopeStatus::Available,.scopeId=std::string(64U,'a')}; }
};
class FixtureMonitor final : public failover::INetworkChangeMonitor {
public:
    bool healthy() const noexcept override { return true; }
    failover::NetworkChangeEvents consumeEvents() noexcept override { return {}; }
};
class FixtureStore final : public failover::IFailoverStateStore {
public:
    failover::FailoverStateLoadResult load(const failover::FailoverStateContext&) override
    { return {.status=failover::FailoverStateLoadStatus::NotFound}; }
    failover::FailoverStateSaveResult save(const failover::FailoverStateContext&,std::uint64_t revision,
        const failover::PersistedFailoverState&) override
    { return {.status=failover::FailoverStateSaveStatus::Saved,.revision=revision+1U}; }
};
class FixtureTime final : public failover::IFailoverSessionTimeSource {
public:
    std::optional<failover::FailoverSessionTimePoint> sample() const noexcept override
    { return failover::FailoverSessionTimePoint{.sessionAnchorId=std::string(64U,'a'),.monotonicMilliseconds=1'000'000U}; }
};
inline app::FailoverPersistenceRuntimeFactory persistence()
{
    return [] {
        auto result=std::make_unique<app::FailoverPersistenceRuntime>();
        result->controllerLease=std::make_unique<FixtureLease>();
        result->networkScopeProvider=std::make_unique<FixtureScope>();
        result->networkChangeMonitor=std::make_unique<FixtureMonitor>();
        result->stateStore=std::make_unique<FixtureStore>();
        result->sessionTimeSource=std::make_unique<FixtureTime>();
        return result;
    };
}
struct RuntimeFixture {
    runtime_state_test::StateFixture state;
    std::shared_ptr<NativeObservation> native=std::make_shared<NativeObservation>();
    std::unique_ptr<app::ClientOrchestrator> controller;
    std::unique_ptr<A4RuntimeControlAdapter> adapter;
    RuntimeFixture()
    {
        expect(state.ticket().run([&] {
            controller=std::make_unique<app::ClientOrchestrator>(
                [value=native] { return std::make_unique<FixtureLifecycle>(value); },
                [value=native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(value); },
                persistence());
            controller->setForeignVpnSourceForTesting([] { return QString{}; });
            controller->configureRuntimeIntent(state.admission,[this] { return state.ticket(); },
                [value=native] { return value->receipt(); });
        }),"A3 denied actual orchestrator composition");
        controller->startClientLifecycle(false);
        waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); },
            "inert lifecycle did not become ready");
        adapter=std::make_unique<A4RuntimeControlAdapter>(*controller,[this] { return state.ticket(); },
            [this](const std::string& id,const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                ++native->receiptPreparations;
                RuntimeConnectionReceipt receipt{id,selectedBinding(),controller->runtimeNextRequestGeneration(),
                    controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,
                    "fixture-session"};
                const std::lock_guard lock(native->mutex);
                native->expected=receipt;
                return receipt;
            });
    }
    RuntimeStateSnapshot snapshot()
    {
        const auto result=state.admission->snapshot(state.ticket());
        expect(result.loaded(),"real A4 durable state unavailable");
        return result.state;
    }
};

inline QJsonObject request(const QString& command,const QString& operationId,quint64 revision,
    QJsonObject parameters={},const QString& requestId="request-1")
{
    QJsonObject result{{"schema",ControlSchemaVersion},{"type","request"},{"request_id",requestId},
        {"command",command},{"expected_revision",QString::number(revision)},
        {"deadline_unix_ms",2000},{"parameters",parameters}};
    if (!operationId.isEmpty()) result.insert("operation_id",operationId);
    return result;
}
inline QJsonObject decode(const QByteArray& frame)
{
    ControlFrameDecoder decoder;
    const auto objects=decoder.append(frame);
    expect(decoder.error()==ControlError::None && objects.size()==1,"expected exactly one valid output frame");
    return objects.front();
}
struct SessionFixture {
    RuntimeFixture runtime;
    PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
    ClientControlServer server;
    ClientControlClient client;
    ClientControlServer::PeerId peer{};
    explicit SessionFixture(ControlServerLimits limits={})
        :server(*runtime.adapter,frontend.policy.principal,"boot-a5",limits),
        client(runtimePeer.verify(),frontend.policy.principal)
    {
        const auto id=server.attach(frontend.verify());
        expect(id.has_value(),"authenticated frontend did not attach to typed server");peer=*id;
        expect(server.receive(peer,client.hello("hello-a5"),1000)==ControlError::None,"server negotiation failed");
        expect(client.receive(server.takeOutput(peer))==ControlError::None,"client negotiation failed");
    }
    QJsonObject transact(const QJsonObject& object)
    {
        expect(server.receive(peer,client.request(object),1000)==ControlError::None,"valid request did not enter bounded queue");
        expect(server.dispatchOne(1000),"queued command was not dispatched");
        const auto frame=server.takeOutput(peer);
        const auto result=decode(frame);
        (void)client.receive(frame);
        return result;
    }
    QJsonObject call(const QString& command,const QString& operationId={},QJsonObject parameters={})
    { return transact(request(command,operationId,runtime.snapshot().revision,parameters)); }
    void status(bool watch=false)
    {
        const auto response=call("status",{},watch ? QJsonObject{{"watch",true}} : QJsonObject{});
        expect(response.value("ok").toBool() && response.value("snapshot").isObject(),"typed status snapshot missing");
    }
};
} // namespace runtime_control_test
