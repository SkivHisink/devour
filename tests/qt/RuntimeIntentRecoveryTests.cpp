#include "src/client_runtime/ClientOrchestrator.h"
#include "app/ClientAccounts.h"
#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#endif
#include "../unit/RuntimeStateTestFixture.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>

#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A4 runtime recovery must use QtCore/Network without a GUI composition"
#endif

void runRuntimeIntentTunnelAgentTests();

namespace {
using namespace devour;
using namespace devour::client_runtime;
using namespace runtime_state_test;
using namespace std::chrono_literals;

RuntimeConnectionBinding selectedBinding(std::uint64_t version=42U)
{
    return {"default", "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222", version,
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "wg_adaptive"};
}

RuntimeConnectionReceipt selectedReceipt(const std::string& id, std::uint64_t version=42U)
{
    return {id, selectedBinding(version), 11U, 12U, 13U,
        "fixture-principal", "fixture-machine", selectedBinding(version).route, "fixture-session"};
}

RuntimeOperationRequest selectedRequest(const std::string& id, std::uint64_t revision)
{
    return {id, revision, selectedBinding(), selectedReceipt(id)};
}

void waitUntil(const std::function<bool()>& predicate, const char* message)
{
    QElapsedTimer deadline;
    deadline.start();
    while (!predicate() && deadline.elapsed()<5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
    expect(predicate(), message);
}

struct NativeObservation {
    enum class Mode { Succeed, WaitForStop, LostReply, WaitInGuard, FailFirstCandidate };
    Mode mode{Mode::Succeed};
    std::atomic<unsigned> connects{}, disconnects{}, cancels{}, bootstraps{}, refreshes{}, adoptions{},
        standbyPrepares{}, promotions{}, exitSelections{};
    std::atomic<std::uint64_t> lastBoundVersion{};
    std::atomic<bool> entered{}, guardEntered{}, cancelled{}, protection{};
    std::mutex mutex;
    std::optional<RuntimeConnectionReceipt> expected, observed;
    std::optional<agent::LocalAgentVpnProfileBinding> assignedBinding;
    agent::ProtectionSnapshot protectionSnapshot;
    bool renewProfile{};
    bool autoPolicy{};
    bool warmStandby{};
    std::string secondProtocol{"wg_adaptive"};
    std::vector<std::string> attemptedCandidates;
    std::optional<RuntimeConnectionReceipt> receipt()
    {
        const std::lock_guard lock(mutex);
        return observed;
    }
};

app::ClientLifecycleSnapshot profile(std::uint64_t version=42U)
{
    const auto binding=selectedBinding(version);
    return {.state=client::EnrollmentState::EnrolledOnline,
        .connectionProfile=agent::LocalAgentVpnProfileBinding{
            binding.profileId,binding.deviceId,version},
        .connectionCandidates={{.id=binding.route,.entryCode="enx_01",
            .protocol=binding.protocol,.priority=0}},
        .connectionPolicy=failover::FailoverPolicy{},
        .profileRefreshAfter=std::chrono::system_clock::now()+std::chrono::hours(1),
        .profileReady=true};
}

// Every dependency is injected. No platform factory, file store, transport,
// native helper, socket, account root or DPAPI implementation is constructed.
class FixtureLifecycle final : public app::IClientLifecycleRuntime {
public:
    explicit FixtureLifecycle(std::shared_ptr<NativeObservation> value): value_(std::move(value)) {}
    app::ClientLifecycleSnapshot bootstrap() override
    {
        ++value_->bootstraps;
        auto result=profile();
        if (value_->autoPolicy || value_->warmStandby) result.connectionCandidates.push_back({
            .id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",.entryCode="msk_01",
            .protocol=value_->secondProtocol,.priority=1});
        if (value_->warmStandby) {
            result.connectionCandidates[0].faultDomain="fixture-primary";
            result.connectionCandidates[1].faultDomain="fixture-reserve";
            result.connectionPolicy->minimumDwell=0s;
            result.connectionPolicy->failureThreshold=1U;
        }
        if (value_->renewProfile) result.profileRefreshAfter=std::chrono::system_clock::now()+300ms;
        return result;
    }
    bool profileRefreshEnabled() const noexcept override { return value_->renewProfile; }
    app::ClientLifecycleSnapshot refreshProfile() override
    {
        ++value_->refreshes;
        auto refreshed=profile(43U);
        // A changed signed fault domain requires an actual replacement. The
        // unchanged healthy roster intentionally keeps its existing binding.
        refreshed.connectionCandidates.front().faultDomain="fixture-renewed";
        return refreshed;
    }
    agent::ProtectionSnapshot protectionStatus() override
    { const std::lock_guard lock(value_->mutex); return value_->protectionSnapshot; }
    client::ClientApiResult<client::DeviceExits> selectExit(const std::string&) override
    { ++value_->exitSelections; return {}; }
private:
    std::shared_ptr<NativeObservation> value_;
};

class FixtureNative final : public failover::IVpnAgent, public failover::IMultiTunnelAgent,
    public agent::ILocalAgentSessionControl {
public:
    explicit FixtureNative(std::shared_ptr<NativeObservation> value): value_(std::move(value)) {}
    void enableKillSwitch() override
    {
        value_->protection=true;
        if (value_->mode==NativeObservation::Mode::WaitInGuard) {
            value_->guardEntered=true;
            waitForCancellation();
            value_->guardEntered=false;
        }
    }
    void disableKillSwitch() override { value_->protection=false; }
    bool isKillSwitchEnabled() const override { return value_->protection; }
    failover::AgentConnectResult connect(const failover::Candidate& candidate) override
    {
        ++value_->connects;
        {
            const std::lock_guard lock(value_->mutex);
            value_->attemptedCandidates.push_back(candidate.id);
        }
        if (value_->mode==NativeObservation::Mode::FailFirstCandidate && candidate.id==selectedBinding().route)
            return failover::AgentConnectResult::failure("engine_start_failure");
        value_->entered=true;
        if (value_->mode==NativeObservation::Mode::WaitForStop) waitForCancellation();
        value_->entered=false;
        if (value_->cancelled) return failover::AgentConnectResult::failure("cancelled");
        {
            const std::lock_guard lock(value_->mutex);
            value_->observed=value_->expected;
            if (value_->observed) value_->observed->selectionId=candidate.id;
        }
        if (value_->mode==NativeObservation::Mode::LostReply)
            return failover::AgentConnectResult::failure("service_unavailable");
        return failover::AgentConnectResult::success();
    }
    void disconnect() override { ++value_->disconnects; ownedCandidate_.clear(); }
    failover::HealthSnapshot health() override { return failover::HealthSnapshot::online(); }
    void cancelPendingConnect() noexcept override { ++value_->cancels; value_->cancelled=true; }
    bool adoptServiceSession(const agent::LocalAgentSessionResult& result,
        const std::vector<failover::Candidate>&) override
    {
        ++value_->adoptions;
        if (!result.selection) return false;
        ownedCandidate_=result.selection->candidateId;
        return true;
    }
    bool adoptExplicitOwnerRelease(const agent::ProtectionSnapshot&) override
    { value_->protection=false; return true; }
    failover::TunnelAgentCapabilities capabilities() const override
    {
        return {.supportsWarmStandby=value_->warmStandby,.supportsDrain=value_->warmStandby,
            .maximumConcurrentTunnels=value_->warmStandby?2U:1U};
    }
    failover::TunnelPrepareResult prepare(const failover::Candidate& candidate) override
    {
        const auto result=connect(candidate);
        if (!result.connected) return failover::TunnelPrepareResult::failure(result.errorCode);
        ownedCandidate_=candidate.id;
        activeHandle_=1U;
        return failover::TunnelPrepareResult::success(1U,candidate.id);
    }
    failover::StandbySupportStatus standbySupport(const failover::Candidate&) const override
    { return {.supported=value_->warmStandby,.reason=value_->warmStandby?
        failover::StandbyUnavailableReason::None:failover::StandbyUnavailableReason::AgentUnsupported}; }
    failover::TunnelPrepareResult prepareStandby(const failover::Candidate& candidate) override
    {
        ++value_->standbyPrepares;
        reserveCandidate_=candidate.id;
        return failover::TunnelPrepareResult::success(activeHandle_==1U?2U:1U,candidate.id);
    }
    failover::TunnelPromotionResult promoteStandby(failover::TunnelHandle expected,
        failover::TunnelHandle reserve) override
    {
        if (expected!=activeHandle_ || reserve==activeHandle_ || reserveCandidate_.empty()) return {};
        ++value_->promotions;
        drainingCandidate_=ownedCandidate_;
        ownedCandidate_=std::exchange(reserveCandidate_,{});
        activeHandle_=reserve;
        const std::lock_guard lock(value_->mutex);
        value_->observed=value_->expected;
        if (value_->observed) value_->observed->selectionId=ownedCandidate_;
        return {.promoted=true,.oldActiveRetained=true};
    }
    bool dropStandby(failover::TunnelHandle handle) override
    {
        if (handle==activeHandle_ || reserveCandidate_.empty()) return false;
        reserveCandidate_.clear();
        return true;
    }
    bool activate(failover::TunnelHandle handle) override
    { return handle==activeHandle_ && !ownedCandidate_.empty(); }
    void drain(failover::TunnelHandle) override {}
    void destroy(failover::TunnelHandle handle) override
    {
        if (handle==activeHandle_) disconnect();
        else if (!drainingCandidate_.empty()) drainingCandidate_.clear();
        else reserveCandidate_.clear();
    }
    failover::HealthSnapshot health(failover::TunnelHandle) override { return health(); }
    failover::PathState pathState(failover::TunnelHandle handle) const override
    {
        for (const auto& path:tunnels()) if (path.handle==handle) return path.state;
        return failover::PathState::Stopped;
    }
    std::vector<failover::TunnelDescriptor> tunnels() const override
    {
        std::vector<failover::TunnelDescriptor> result;
        if (!ownedCandidate_.empty()) result.push_back({activeHandle_,ownedCandidate_,failover::PathState::Active});
        if (!reserveCandidate_.empty()) result.push_back({activeHandle_==1U?2U:1U,reserveCandidate_,failover::PathState::Ready});
        if (!drainingCandidate_.empty()) result.push_back({activeHandle_==1U?2U:1U,drainingCandidate_,failover::PathState::Draining});
        return result;
    }
    std::optional<failover::TunnelHandle> activeTunnel() const override
    { return ownedCandidate_.empty()?std::nullopt:std::optional<failover::TunnelHandle>{activeHandle_}; }
    bool adoptServiceOwnedCleanup(bool retainPrimary,bool protectedState) override
    {
        if (!retainPrimary) { ownedCandidate_.clear(); reserveCandidate_.clear(); drainingCandidate_.clear(); }
        value_->protection=protectedState;
        return true;
    }
private:
    void waitForCancellation()
    {
        const auto deadline=std::chrono::steady_clock::now()+3s;
        while (!value_->cancelled && std::chrono::steady_clock::now()<deadline) QThread::msleep(1);
    }
    std::shared_ptr<NativeObservation> value_;
    std::string ownedCandidate_;
    std::string reserveCandidate_,drainingCandidate_;
    failover::TunnelHandle activeHandle_{1U};
};

class FixtureLease final : public failover::IFailoverControllerLease {
public:
    failover::FailoverControllerLeaseStatus tryAcquire() noexcept override
    { return failover::FailoverControllerLeaseStatus::Acquired; }
    failover::FailoverControllerLeaseStatus status() const noexcept override
    { return failover::FailoverControllerLeaseStatus::Acquired; }
};

agent::ProtectionSnapshot onlineProtection()
{
    return {.available=true,.mode=agent::protection::ProtectionMode::Strict,
        .phase=agent::protection::ProtectionPhase::OnlineProtected,
        .generation={.machineSessionId={1U},.value=2U},
        .observed=agent::ProtectionObservation::Protected,
        .error=agent::protection::ProtectionError::None};
}
struct ServiceObservation { std::atomic<unsigned> reads{}; bool connected{true}; };
class FixtureServiceClient final : public agent::ILocalAgentClient {
public:
    explicit FixtureServiceClient(std::shared_ptr<ServiceObservation> value): value_(std::move(value)) {}
    agent::LocalAgentCapabilities capabilities() override { return {.available=true}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    { throw std::runtime_error("discovery fixture attempted profile staging"); }
    agent::LocalAgentSessionResult sessionStatus() override
    {
        ++value_->reads;
        if (!value_->connected) return {};
        const auto binding=selectedBinding();
        return {.state=agent::LocalAgentConnectionState::Connected,
            .selection=agent::LocalAgentSessionSelection{
                binding.profileId,binding.deviceId,binding.manifestVersion,binding.route}};
    }
    agent::ProtectionSnapshot protectionStatus() override
    { return onlineProtection(); }
private:
    std::shared_ptr<ServiceObservation> value_;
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
class FixtureFailoverStore final : public failover::IFailoverStateStore {
public:
    failover::FailoverStateLoadResult load(const failover::FailoverStateContext&) override
    { return {.status=failover::FailoverStateLoadStatus::NotFound}; }
    failover::FailoverStateSaveResult save(const failover::FailoverStateContext&,
        std::uint64_t revision,const failover::PersistedFailoverState&) override
    { return {.status=failover::FailoverStateSaveStatus::Saved,.revision=revision+1U}; }
};
class FixtureTime final : public failover::IFailoverSessionTimeSource {
public:
    std::optional<failover::FailoverSessionTimePoint> sample() const noexcept override
    { return failover::FailoverSessionTimePoint{.sessionAnchorId=std::string(64U,'a'),.monotonicMilliseconds=1'000'000U}; }
};

app::FailoverPersistenceRuntimeFactory persistence()
{
    return [] {
        auto runtime=std::make_unique<app::FailoverPersistenceRuntime>();
        runtime->controllerLease=std::make_unique<FixtureLease>();
        runtime->networkScopeProvider=std::make_unique<FixtureScope>();
        runtime->networkChangeMonitor=std::make_unique<FixtureMonitor>();
        runtime->stateStore=std::make_unique<FixtureFailoverStore>();
        runtime->sessionTimeSource=std::make_unique<FixtureTime>();
        return runtime;
    };
}

struct RuntimeFixture {
    StateFixture state;
    std::shared_ptr<NativeObservation> native=std::make_shared<NativeObservation>();
    std::unique_ptr<QTemporaryDir> accountRoot;
    std::shared_ptr<void> accountParentHeld;
    std::shared_ptr<app::ClientAccounts> accounts;
    std::string secondAccount;
    std::unique_ptr<app::ClientOrchestrator> controller;
    std::uint64_t admittedStartEpoch{};
    explicit RuntimeFixture(NativeObservation::Mode mode=NativeObservation::Mode::Succeed,
        bool renew=false,bool autoPolicy=false,bool withAccounts=false,bool warmStandby=false,
        bool mixedProtocols=false)
    {
        native->mode=mode;
        native->renewProfile=renew;
        native->autoPolicy=autoPolicy;
        native->warmStandby=warmStandby;
        if (mixedProtocols) native->secondProtocol="hysteria2";
        if (withAccounts) {
            expect(state.ticket().run([&] {
                const auto parent=agent::resolveWindowsLocalAppDataStorageRoot();
                expect(parent.held!=nullptr,"cannot resolve canonical synthetic account fixture parent");
                accountParentHeld=parent.held;
                accountRoot=std::make_unique<QTemporaryDir>(QString::fromStdWString(parent.path.wstring())+
                    QStringLiteral("/Devour-a4-account-XXXXXX"));
                expect(accountRoot->isValid(),"synthetic account temporary root unavailable");
                const auto root=std::filesystem::path(accountRoot->path().toStdWString()).make_preferred()/"client";
                std::filesystem::create_directories(root);
                accounts=std::make_shared<app::ClientAccounts>(root);
                expect(accounts->indexReadable(),"synthetic account index not admitted in test TEMP root");
                secondAccount=accounts->create();
                expect(!secondAccount.empty(),"cannot seed synthetic inactive account index entry");
            }),"A3 admission refused synthetic account fixture creation");
        }
        compose();
    }
    void compose()
    {
        expect(state.ticket().run([&] {
            controller=std::make_unique<app::ClientOrchestrator>(
                [value=native] { return std::make_unique<FixtureLifecycle>(value); },
                [value=native](agent::LocalAgentVpnProfileBinding binding) {
                    value->lastBoundVersion=binding.manifestVersion;
                    { const std::lock_guard lock(value->mutex); value->assignedBinding=binding; }
                    return std::make_unique<FixtureNative>(value);
                },persistence());
            if (accounts) controller->setClientAccounts(accounts);
            controller->setForeignVpnSourceForTesting([] { return QString{}; });
            controller->configureRuntimeIntent(state.admission,[this] { return state.ticket(); },
                [value=native] { return value->receipt(); });
            QObject::connect(controller.get(),&app::ClientOrchestrator::connectionChanged,
                controller.get(),[this] {
                    if (!native->renewProfile) return;
                    const std::lock_guard lock(native->mutex);
                    if (!native->assignedBinding || native->assignedBinding->manifestVersion!=43U || !native->expected) return;
                    // Observe the assigned signed binding and live local generations
                    // on the owner thread. The native fake publishes this identity
                    // only after its own Connect effect; no ledger value is read.
                    native->expected->binding.profileId=native->assignedBinding->profileId;
                    native->expected->binding.deviceId=native->assignedBinding->deviceId;
                    native->expected->binding.manifestVersion=native->assignedBinding->manifestVersion;
                    native->expected->requestGeneration=controller->requestGenerationForTesting();
                    native->expected->coreGeneration=controller->runtimeCoreGeneration();
                });
        }),"A3 admission refused actual orchestrator composition");
        controller->startClientLifecycle(false);
        waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); },
            "inert actual orchestrator bootstrap did not become ready");
    }
    RuntimeStateSnapshot snapshot()
    {
        const auto result=state.admission->snapshot(state.ticket());
        expect(result.loaded(),"runtime snapshot unavailable");
        return result.state;
    }
    RuntimeOperationRequest requestForStart(const std::string& id)
    {
        auto request=selectedRequest(id,snapshot().revision);
        request.expectedReceipt->requestGeneration=controller->runtimeNextRequestGeneration();
        request.expectedReceipt->coreGeneration=controller->runtimeCoreGeneration();
        return request;
    }
    RuntimeOperationResult start(const std::string& id="start-1")
    {
        return dispatchStart(requestForStart(id));
    }
    RuntimeOperationResult startAuto(const std::string& id="auto-start")
    {
        auto request=requestForStart(id);
        request.binding.route="auto";
        request.binding.protocol="auto";
        request.expectedReceipt->binding=request.binding;
        return dispatchStart(request);
    }
    RuntimeOperationResult dispatchStart(const RuntimeOperationRequest& request)
    {
        { const std::lock_guard lock(native->mutex); native->expected=request.expectedReceipt; }
        auto result=controller->runtimeStart(request);
        if (result.operation) admittedStartEpoch=result.operation->token.cancelEpoch;
        return result;
    }
    RuntimeOperationResult stop(const std::string& id="stop-1",RuntimeOperationKind kind=RuntimeOperationKind::Stop)
    { return controller->runtimeStop(stopRequest(id,snapshot().revision),kind); }
    void reconstruct()
    {
        controller.reset();
        state.reconstruct();
        compose();
    }
};

void assertStopped(RuntimeFixture& fixture,unsigned connects,const char* message)
{
    const auto durable=fixture.snapshot();
    expect(!durable.desired.connected && durable.cancelEpoch>fixture.admittedStartEpoch,message);
    expect(!fixture.controller->connectionRequestedForTesting(),"Stop retained orchestrator connection request");
    fixture.controller->retry();
    fixture.controller->processNetworkChangeForTesting();
    fixture.controller->pollHealthForTesting();
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    expect(fixture.native->connects==connects,"late retry/network callback revived native Start after Stop");
}

void stopMatrix()
{
    runRuntimeIntentTunnelAgentTests();
    {
        std::cout<<"CHECK raw selection writers require the admitted operation\n";
        RuntimeFixture fixture(NativeObservation::Mode::Succeed,false,true,false,false,true);
        const auto state=fixture.snapshot();
        const auto pin=fixture.controller->managedProtocolPin();
        const auto eligible=fixture.controller->eligibleCandidateCount();
        fixture.controller->selectExit(QStringLiteral("fixture-other-exit"));
        expect(fixture.controller->routePreferenceError()==QStringLiteral("operation_admission_required") &&
            fixture.native->exitSelections==0U,"raw exit selection reached the lifecycle without operation admission");
        expect(!fixture.controller->setManagedProtocolPin(QStringLiteral("hysteria2")) &&
            !fixture.controller->setEntryPool({QStringLiteral("msk_01")}) &&
            !fixture.controller->reconnectWithProtocol(QStringLiteral("hysteria2")) &&
            !fixture.controller->reconnectWithEntryPool({QStringLiteral("msk_01")}),
            "raw disconnected selection/reconnect writer bypassed operation admission");
        expect(fixture.snapshot().revision==state.revision && fixture.native->connects==0U &&
            fixture.controller->managedProtocolPin()==pin && fixture.controller->eligibleCandidateCount()==eligible,
            "rejected raw selection changed native work, ledger revision or current preferences");
        bool attacked=false,admitted=true;
        QString attackError;
        QObject attackContext;
        QObject::connect(fixture.controller.get(),&app::ClientOrchestrator::connectionChanged,
            &attackContext,[&] {
                if (attacked || fixture.controller->managedProtocolPin()==pin) return;
                attacked=true;
                admitted=fixture.controller->setManagedProtocolPin(QStringLiteral("hysteria2"));
                attackError=fixture.controller->routePreferenceError();
            });
        expect(fixture.start("selection-admitted").accepted() && fixture.native->connects==1U,
            "admitted typed Start could not apply its own protected selection");
        expect(attacked && !admitted && attackError==QStringLiteral("operation_admission_required"),
            "reentrant raw writer reused the one-use admitted selection context");
        expect(fixture.stop().accepted(),"Stop after admitted selection failed");
        assertStopped(fixture,1U,"Stop after admitted selection lost revocation");
    }
    std::cout<<"CHECK actual Stop before queued Start\n";
    // Capture Start on the Qt queue, then commit Stop before its dispatch.
    {
        RuntimeFixture fixture;
        RuntimeOperationResult queued;
        const auto request=fixture.requestForStart("queued-start");
        QTimer::singleShot(0,fixture.controller.get(),[&] { queued=fixture.controller->runtimeStart(request); });
        expect(fixture.stop().accepted(),"Stop before queued Start did not commit revocation");
        QCoreApplication::processEvents(QEventLoop::AllEvents,20);
        expect(!queued.accepted() && fixture.native->connects==0U,
            "queued Start crossed durable Stop revocation");
        assertStopped(fixture,0U,"Stop before queued Start lost durable revocation");
    }
    for (const auto mode : {NativeObservation::Mode::WaitInGuard,NativeObservation::Mode::WaitForStop}) {
        std::cout<<"CHECK actual Stop during "<<(mode==NativeObservation::Mode::WaitInGuard?"guard":"Connect")<<'\n';
        RuntimeFixture fixture(mode);
        bool stopDelivered=false;
        RuntimeOperationResult stopped;
        QTimer timer;
        timer.setInterval(1);
        QObject::connect(&timer,&QTimer::timeout,[&] {
            if (!(fixture.native->entered || fixture.native->guardEntered)) return;
            timer.stop();
            stopped=fixture.stop();
            stopDelivered=true;
        });
        timer.start();
        const auto result=fixture.start();
        timer.stop();
        expect(result.accepted(),"explicit Start did not commit before inert native boundary");
        expect(stopDelivered && stopped.accepted(),"in-flight Stop was not independently admitted");
        expect(fixture.native->cancels>0U,"in-flight Stop did not reach independent cancellation lane");
        const auto expected=mode==NativeObservation::Mode::WaitInGuard?0U:1U;
        expect(fixture.native->connects==expected,"Stop after guard admitted a late native Connect");
        assertStopped(fixture,expected,"in-flight Stop lost durable intent revocation");
    }
    {
        std::cout<<"CHECK actual Stop after lost reply\n";
        RuntimeFixture fixture(NativeObservation::Mode::LostReply);
        expect(fixture.start("lost-start").accepted(),"lost-reply Start was not admitted");
        expect(fixture.native->connects==1U && fixture.native->receipt().has_value(),
            "lost-reply fixture did not execute the inert native effect");
        const auto before=fixture.snapshot();
        const auto* operation=findRuntimeOperation(before,"lost-start");
        expect(operation && (terminalRuntimeOperation(operation->phase) ||
            operation->phase==RuntimeOperationPhase::OutcomeUnknown),
            "lost reply has neither terminal proof nor queryable outcome_unknown");
        expect(fixture.stop("lost-stop").accepted(),"Stop after lost reply did not commit revocation");
        assertStopped(fixture,1U,"Stop after lost reply lost durable revocation");
        fixture.reconstruct();
        expect(!fixture.controller->runtimeAdoptReceipt(*fixture.native->receipt()).accepted(),
            "reconstruction adopted a receipt revoked after lost reply");
        expect(fixture.native->connects==1U,"reconstruction made a fresh Start after lost reply");
    }
    for (const auto kind : {RuntimeOperationKind::Cancel,RuntimeOperationKind::AccountSwitch,
        RuntimeOperationKind::ExternalOwnerStop,RuntimeOperationKind::AdministratorStop,RuntimeOperationKind::Uninstall}) {
        RuntimeFixture fixture;
        expect(fixture.start().accepted() && fixture.native->connects==1U,"external revocation fixture failed Start");
        expect(fixture.stop("external-stop",kind).accepted(),"external owner/admin/uninstall did not revoke intent");
        assertStopped(fixture,1U,"external revocation did not retain durable Stop epoch");
    }
    {
        RuntimeFixture fixture;
        expect(fixture.start().accepted(),"ordinary Stop fixture failed Start");
        fixture.controller->stop();
        assertStopped(fixture,1U,"ordinary orchestrator Stop bypassed durable revocation");
    }
    {
        RuntimeFixture fixture;
        expect(fixture.start().accepted(),"ordinary Cancel fixture failed Start");
        fixture.controller->cancelConnection();
        assertStopped(fixture,1U,"ordinary orchestrator Cancel bypassed durable revocation");
    }
    {
        RuntimeFixture fixture;
        expect(fixture.start().accepted() && fixture.native->connects==1U,
            "unavailable-storage Stop fixture failed initial Start");
        const auto committed=fixture.state.storage->bytes;
        fixture.state.storage->failWrite=true;
        const auto stopped=fixture.stop("failed-durable-stop");
        expect(!stopped.accepted() && fixture.state.storage->bytes==committed,
            "failed durable Stop was reported successful or changed committed bytes");
        expect(stopped.error==RuntimeStateError::Unavailable ||
            stopped.error==RuntimeStateError::OutcomeUnknown,
            "failed durable Stop lost its unavailable/unknown result");
        fixture.controller->retry();
        fixture.controller->processNetworkChangeForTesting();
        expect(fixture.native->connects==1U,"failed Stop save retained live automatic Start authority");
    }
    {
        RuntimeFixture fixture(NativeObservation::Mode::Succeed,true);
        expect(fixture.start().accepted(),"internal replacement fixture failed Start");
        const auto initialEpoch=fixture.snapshot().cancelEpoch;
        waitUntil([&] { return fixture.native->lastBoundVersion==43U && !fixture.controller->clientLifecycleBusy(); },
            "actual internal replacement did not publish its new signed binding");
        const auto state=fixture.snapshot();
        expect(fixture.native->refreshes>0U,"internal replacement bypassed the actual signed refresh worker");
        const auto* renewed=findRuntimeOperation(state,"start-1");
        std::cout<<"DIAG renewal connects="<<fixture.native->connects<<" cancels="<<fixture.native->cancels
            <<" manifest="<<state.desired.binding.manifestVersion<<" phase="
            <<(renewed?static_cast<int>(renewed->phase):-1)<<" cancelled="<<fixture.native->cancelled<<'\n';
        expect(state.desired.connected && state.cancelEpoch==initialEpoch,
            "internal profile replacement created an owner Stop revocation");
        expect(std::all_of(state.operations.begin(),state.operations.end(),[](const auto& operation) {
            return operation.token.kind==RuntimeOperationKind::Start;
        }),"internal replacement persisted a fabricated Stop operation");
        expect(fixture.native->connects==2U && fixture.controller->online() &&
            state.desired.binding.manifestVersion==43U && renewed &&
            renewed->phase==RuntimeOperationPhase::Succeeded && renewed->receipt &&
            renewed->receipt->binding.manifestVersion==43U && renewed->receipt==fixture.native->receipt(),
            "internal replacement lacked successful exact observed manifest43 proof");
        expect(fixture.stop().accepted(),"explicit Stop after internal replacement failed");
    }
    {
        RuntimeFixture fixture;
        const auto service=std::make_shared<ServiceObservation>();
        service->connected=false;
        fixture.controller->setSessionControlClientFactory([service] {
            return std::make_unique<FixtureServiceClient>(service);
        });
        waitUntil([&] { return service->reads>0U; },"external-owner fixture did not read authenticated service prefix");
        expect(fixture.start("external-observed-start").accepted() && fixture.native->connects==1U,
            "external-owner observation fixture failed initial Start");
        const auto initialEpoch=fixture.snapshot().cancelEpoch;
        auto stopped=onlineProtection();
        stopped.generation.value=3U;
        stopped.lastOwnerStop=stopped.generation;
        stopped.phase=agent::protection::ProtectionPhase::IdleOpen;
        stopped.observed=agent::ProtectionObservation::Open;
        {
            const std::lock_guard lock(fixture.native->mutex);
            fixture.native->protectionSnapshot=stopped;
        }
        fixture.controller->refreshProtectionStatus();
        waitUntil([&] { return fixture.snapshot().cancelEpoch>initialEpoch; },
            "authenticated external owner Stop observation did not durably revoke intent");
        const auto state=fixture.snapshot();
        expect(!state.desired.connected && std::any_of(state.operations.begin(),state.operations.end(),[](const auto& op) {
            return op.token.kind==RuntimeOperationKind::ExternalOwnerStop;
        }),"actual external owner observation did not retain its distinct revocation operation");
        fixture.controller->retry();
        expect(fixture.native->connects==1U,"external owner observation renewed native Start authority");
    }
    {
        RuntimeFixture fixture(NativeObservation::Mode::FailFirstCandidate,false,true);
        const auto started=fixture.startAuto();
        expect(started.accepted() && fixture.native->connects==2U,
            "automatic signed fallback did not continue after an explicit known native failure");
        const auto state=fixture.snapshot();
        const auto* operation=findRuntimeOperation(state,"auto-start");
        expect(operation && operation->phase==RuntimeOperationPhase::Succeeded && operation->receipt &&
            operation->receipt->selectionId=="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" &&
            operation->token.operationId=="auto-start" && state.operations.size()==1U &&
            state.cancelEpoch==fixture.admittedStartEpoch && state.desired.binding.route=="auto" &&
            state.desired.binding.protocol=="auto",
            "automatic fallback replaced explicit intent, fabricated Stop or lost exact second-candidate proof");
        expect(fixture.stop().accepted(),"Stop after automatic fallback failed");
        assertStopped(fixture,2U,"Stop after automatic fallback failed to revoke the original intent");
    }
    {
        RuntimeFixture fixture(NativeObservation::Mode::LostReply,false,true);
        expect(fixture.startAuto("auto-lost").accepted(),"automatic lost-reply fixture Start not admitted");
        expect(fixture.native->connects==1U,"ambiguous native reply tried a fresh automatic fallback candidate");
        const auto state=fixture.snapshot();
        const auto* operation=findRuntimeOperation(state,"auto-lost");
        expect(operation && operation->phase==RuntimeOperationPhase::OutcomeUnknown,
            "automatic lost-reply operation did not retain outcome_unknown");
        expect(fixture.stop().accepted(),"Stop after automatic lost reply failed");
        assertStopped(fixture,1U,"Stop after automatic lost reply did not revoke continuation");
    }
    {
        std::cout<<"CHECK explicit replacement Start changes route and protocol once\n";
        RuntimeFixture fixture(NativeObservation::Mode::Succeed,false,true,false,false,true);
        const auto original=fixture.requestForStart("explicit-first");
        expect(fixture.dispatchStart(original).accepted() && fixture.native->connects==1U &&
            fixture.controller->online(),"explicit replacement fixture never connected its initial route");
        const auto originalEpoch=fixture.snapshot().cancelEpoch;
        auto next=fixture.requestForStart("explicit-second");
        next.binding.route="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        next.binding.protocol="hysteria2";
        next.expectedReceipt->binding=next.binding;
        next.expectedReceipt->selectionId=next.binding.route;
        const auto replaced=fixture.dispatchStart(next);
        std::cout<<"DIAG explicit replacement error="<<static_cast<int>(replaced.error)
            <<" phase="<<(replaced.operation?static_cast<int>(replaced.operation->phase):-1)
            <<" connects="<<fixture.native->connects<<" cancels="<<fixture.native->cancels
            <<" cancelled="<<fixture.native->cancelled<<" request="<<fixture.controller->requestGenerationForTesting()
            <<" expected_request="<<next.expectedReceipt->requestGeneration<<" route_error="
            <<fixture.controller->routePreferenceError().toStdString()<<'\n';
        expect(replaced.accepted() && fixture.native->connects==2U,
            "new explicit Start while Online did not perform one protected route/protocol replacement");
        const auto state=fixture.snapshot();
        expect(state.desired.connected && state.desired.operationId=="explicit-second" &&
            state.desired.binding.route==next.binding.route && state.desired.binding.protocol=="hysteria2" &&
            fixture.controller->online() && replaced.operation &&
            replaced.operation->phase==RuntimeOperationPhase::Succeeded &&
            replaced.operation->receipt && replaced.operation->receipt->selectionId==next.binding.route &&
            replaced.operation->receipt==fixture.native->receipt() &&
            state.cancelEpoch>originalEpoch && std::all_of(state.operations.begin(),state.operations.end(),[](const auto& op) {
                return op.token.kind==RuntimeOperationKind::Start;
            }),"explicit replacement lost desired selection or fabricated an internal Stop operation");
        const auto selectedPin=fixture.controller->managedProtocolPin();
        const auto selectedEligible=fixture.controller->eligibleCandidateCount();
        expect(!fixture.controller->reconnectWithProtocol(QStringLiteral("wireguard")) &&
            !fixture.controller->reconnectWithEntryPool({QStringLiteral("enx_01")}) &&
            !fixture.controller->setManagedProtocolPin(QStringLiteral("wireguard")) &&
            !fixture.controller->setEntryPool({QStringLiteral("enx_01")}) &&
            fixture.controller->routePreferenceError()==QStringLiteral("operation_admission_required"),
            "raw Online selection writer bypassed typed operation admission");
        expect(fixture.snapshot().revision==state.revision && fixture.native->connects==2U &&
            fixture.controller->managedProtocolPin()==selectedPin &&
            fixture.controller->eligibleCandidateCount()==selectedEligible,
            "rejected raw Online selection changed durable or native intent");
        const auto replay=fixture.controller->runtimeStart(original);
        expect(replay.accepted() && replay.replayed && fixture.native->connects==2U &&
            fixture.snapshot().desired.operationId=="explicit-second",
            "old operation replay reconnected or displaced the newer explicit Start");
        expect(fixture.stop().accepted(),"Stop after explicit route/protocol replacement failed");
        assertStopped(fixture,2U,"Stop after explicit replacement did not revoke its current intent");
    }
    {
        RuntimeFixture fixture(NativeObservation::Mode::Succeed,false,false,true);
        expect(fixture.controller->clientCanSwitchAccount(),"synthetic account switch fixture not ready");
        const auto index=fixture.accountRoot->path()+QStringLiteral("/client/accounts.json");
        const auto readIndex=[&] {
            QFile file(index);
            expect(file.open(QIODevice::ReadOnly),"cannot read known synthetic account index");
            return file.readAll();
        };
        const auto before=readIndex();
        fixture.state.storage->failWrite=true;
        fixture.controller->switchClientAccount(QString::fromStdString(fixture.secondAccount));
        expect(fixture.accounts->activeId().empty() && readIndex()==before &&
            fixture.controller->clientAccountError()==QStringLiteral("account_mutation_not_admitted"),
            "actual account index changed before durable AccountSwitch admission");
        fixture.state.storage->failWrite=false;
        fixture.controller->switchClientAccount(QString::fromStdString(fixture.secondAccount));
        waitUntil([&] { return !fixture.controller->clientLifecycleBusy(); },
            "admitted synthetic account switch did not finish its actual worker");
        const auto state=fixture.snapshot();
        expect(fixture.accounts->activeId()==fixture.secondAccount && !state.desired.connected &&
            std::any_of(state.operations.begin(),state.operations.end(),[](const auto& operation) {
                return operation.token.kind==RuntimeOperationKind::AccountSwitch;
            }) && fixture.native->connects==0U,
            "actual account switch lacked durable revocation or started an unsolicited native connection");
    }
    std::cout<<"PASS actual QtCore orchestrator durable Stop matrix\n";
}

void receiptAdoption()
{
    RuntimeFixture fixture;
    expect(fixture.start("adopt-start").accepted(),"receipt fixture Start not admitted");
    expect(fixture.native->connects==1U,"receipt fixture did not perform exactly one initial native Start");
    const auto exact=fixture.native->receipt();
    expect(exact.has_value(),"inert native action did not publish its observed receipt");
    fixture.reconstruct();
    expect(fixture.native->connects==1U,"reconstructed production orchestrator automatically issued fresh Start");
    const std::vector<std::function<void(RuntimeConnectionReceipt&)>> mutations{
        [](auto& r) { r.operationId+="-foreign"; },
        [](auto& r) { r.binding.accountId+="-foreign"; },
        [](auto& r) { r.binding.profileId+="-foreign"; },
        [](auto& r) { r.binding.deviceId+="-foreign"; },
        [](auto& r) { ++r.binding.manifestVersion; },
        [](auto& r) { r.binding.route+="-foreign"; },
        [](auto& r) { r.binding.protocol+="-foreign"; },
        [](auto& r) { ++r.requestGeneration; },
        [](auto& r) { ++r.coreGeneration; },
        [](auto& r) { ++r.serviceGeneration; },
        [](auto& r) { r.principalId+="-foreign"; },
        [](auto& r) { r.machineId+="-foreign"; },
        [](auto& r) { r.selectionId+="-foreign"; },
        [](auto& r) { r.sessionId+="-foreign"; },
        [](auto& r) { r.principalId.clear(); }
    };
    for (const auto& mutate : mutations) {
        auto observed=*exact;
        mutate(observed);
        const auto bytes=fixture.state.storage->bytes;
        const auto adopted=fixture.controller->runtimeAdoptReceipt(observed);
        expect(!adopted.accepted(),"recovery adopted mismatched/missing receipt identity dimension");
        expect(fixture.state.storage->bytes==bytes,"rejected receipt mutated durable operation/intent");
        expect(fixture.native->connects==1U,"mismatched receipt attempted a fresh native Start");
    }
    const auto adopted=fixture.controller->runtimeAdoptReceipt(*exact);
    expect(adopted.accepted(),"exact reconstructed receipt was not adopted");
    expect(adopted.operation && adopted.operation->phase==RuntimeOperationPhase::Succeeded,
        "exact adoption did not retain terminal native proof");
    fixture.controller->start();
    fixture.controller->retry();
    fixture.controller->processNetworkChangeForTesting();
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    expect(fixture.native->connects==1U,"read-only adoption created automatic fresh Start authority");
    expect(fixture.stop("adopt-stop").accepted(),"Stop after exact adoption was not admitted");
    expect(!fixture.controller->runtimeAdoptReceipt(*exact).accepted(),"late exact receipt revived revoked intent");
    fixture.reconstruct();
    expect(!fixture.controller->runtimeAdoptReceipt(*exact).accepted(),"retained Stop was lost during reconstruction");
    expect(fixture.native->connects==1U,"revoked reconstruction issued fresh native Start");
    // Exercise the actual asynchronous ServiceStatus adoption path. A generic
    // Connected selection stays identical while only service/session identity
    // changes in the independent native receipt observation.
    for (const int changedDimension : {0,1,2}) {
        RuntimeFixture discovery;
        expect(discovery.start("discovery-start").accepted(),"discovery fixture failed initial Start");
        const auto receipt=discovery.native->receipt();
        expect(receipt.has_value(),"discovery fixture did not produce native receipt");
        discovery.reconstruct();
        expect(discovery.controller->runtimeAdoptReceipt(*receipt).accepted(),
            "discovery fixture exact receipt admission failed");
        const auto service=std::make_shared<ServiceObservation>();
        discovery.controller->setSessionControlClientFactory([service] {
            return std::make_unique<FixtureServiceClient>(service);
        });
        if (changedDimension!=0) {
            const std::lock_guard lock(discovery.native->mutex);
            if (changedDimension==1) discovery.native->observed->sessionId+="-replaced";
            else ++discovery.native->observed->serviceGeneration;
        }
        waitUntil([&] { return service->reads>=2U; },"actual ServiceStatus discovery was not exercised");
        QCoreApplication::processEvents(QEventLoop::AllEvents,20);
        if (changedDimension==0) {
            expect(discovery.native->adoptions>0U && discovery.controller->connectionRequestedForTesting(),
                "exact native discovery receipt did not adopt the surviving session");
        } else {
            expect(discovery.native->adoptions==0U && !discovery.controller->connectionRequestedForTesting(),
                "same selection with changed service/session identity bypassed exact receipt adoption");
        }
        expect(discovery.native->connects==1U,"ServiceStatus discovery issued fresh native Start");
    }
    {
        std::cout<<"CHECK warm reserve keeps exact primary receipt across reconstruction\n";
        RuntimeFixture warm(NativeObservation::Mode::Succeed,false,true,false,true);
        expect(warm.startAuto("warm-primary").accepted(),"warm primary Start not admitted");
        waitUntil([&] { return warm.native->standbyPrepares==1U &&
            warm.controller->standbyState()==QStringLiteral("Ready"); },
            "actual runtime did not prepare its second signed warm handle");
        const auto primary=warm.native->receipt();
        expect(primary.has_value(),"warm primary did not publish its observed receipt");
        const auto state=warm.snapshot();
        const auto* operation=findRuntimeOperation(state,"warm-primary");
        expect(operation && operation->phase==RuntimeOperationPhase::Succeeded &&
            operation->receipt==primary && primary->selectionId==selectedBinding().route,
            "reserve prepare replaced or erased the active primary receipt");
        warm.reconstruct();
        expect(warm.controller->runtimeAdoptReceipt(*primary).accepted(),
            "reconstruction could not adopt the primary after a reserve prepare");
        const auto service=std::make_shared<ServiceObservation>();
        warm.controller->setSessionControlClientFactory([service] {
            return std::make_unique<FixtureServiceClient>(service);
        });
        waitUntil([&] { return warm.native->adoptions>0U && warm.controller->connectionRequestedForTesting(); },
            "actual ServiceStatus path did not read-only adopt the surviving warm primary");
        QCoreApplication::processEvents(QEventLoop::AllEvents,20);
        expect(warm.native->connects==1U && warm.native->standbyPrepares==1U,
            "warm receipt adoption manufactured fresh primary or reserve Start authority");
    }
    {
        std::cout<<"CHECK warm promotion retains original explicit intent\n";
        RuntimeFixture warm(NativeObservation::Mode::Succeed,false,true,false,true);
        expect(warm.startAuto("warm-promote").accepted(),"warm promotion Start not admitted");
        waitUntil([&] { return warm.native->standbyPrepares==1U &&
            warm.controller->standbyState()==QStringLiteral("Ready"); },
            "warm promotion fixture never prepared its reserve handle");
        const auto epoch=warm.snapshot().cancelEpoch;
        warm.controller->submitHealthSampleForTesting(failover::HealthSnapshot::hardFailureSample());
        waitUntil([&] { return warm.native->promotions==1U; },"actual runtime did not promote its warm reserve");
        const auto state=warm.snapshot();
        const auto* operation=findRuntimeOperation(state,"warm-promote");
        expect(operation && operation->phase==RuntimeOperationPhase::Succeeded && operation->receipt &&
            operation->receipt->selectionId=="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" &&
            operation->token.operationId=="warm-promote" && state.cancelEpoch==epoch && state.desired.connected,
            "warm promotion lost exact reserve proof or created a fabricated owner Stop");
        const auto prepared=warm.native->standbyPrepares.load();
        expect(warm.stop("warm-stop").accepted(),"Stop after warm promotion failed");
        assertStopped(warm,1U,"Stop after warm promotion did not revoke the original intent");
        expect(warm.native->standbyPrepares==prepared,"late reserve callback survived durable Stop");
    }
    std::cout<<"PASS exact receipt adoption: 15 independent identity negatives; native Starts remain 1\n";
}
} // namespace

int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);
    QTemporaryDir settingsRoot;
    if (!settingsRoot.isValid()) { std::cerr<<"FAIL isolated QSettings root unavailable\n"; return 1; }
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settingsRoot.path());
    QCoreApplication::setOrganizationName(QStringLiteral("DevourA4Fixture"));
    QCoreApplication::setApplicationName(QStringLiteral("RuntimeIntentRecovery"));
    try {
        expect(argc==2,"exact A4 fixture mode required");
        const std::string mode=argv[1];
        if (mode=="stop") stopMatrix();
        else if (mode=="adoption") receiptAdoption();
        else throw std::runtime_error("unknown A4 fixture mode");
        return 0;
    } catch (const std::exception& error) {
        std::cerr<<"FAIL "<<error.what()<<'\n';
        return 1;
    }
}
