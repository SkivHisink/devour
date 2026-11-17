#define wmain devourMaintenanceServiceMain
#include "../../agent/windows/AgentServiceMain.cpp"
#undef wmain

#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

namespace devour::agent {
class DiagnosticActorTestFixture final {
public:
    static AuthenticatedDiagnosticActor forRecord(const protection::JournalRecord& record,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey key{}; key.fill(81U);
        return AuthenticatedDiagnosticActor(key, record.owner.authorizationEpoch, lifetime,
            record.owner.principalDigest, record.owner.logonDigest);
    }
};
}

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;
void check(bool value, const std::string& text) { if (!value) { std::cerr << "ASSERT " << text << '\n'; throw std::runtime_error(text); } }
Digest32 testDigest(std::uint8_t seed) { Digest32 value{}; value.fill(seed); return value; }
SessionId testSession() { SessionId value{}; value.fill(42U); return value; }
ClockSample testClock() { return {.bootIdDigest=testDigest(60U), .bootElapsedMs=10'000U, .wallUnixSeconds=2'000'000'000U, .trusted=true}; }
SelectionReference testSelectionProof() { return {.stagedSelectionDigest=testDigest(70U), .profileValidityAnchorDigest=testDigest(80U), .lanSelectionDigest=testDigest(90U), .stagedSelectionPresent=true, .profileValidityAnchorPresent=true, .lanSelectionPresent=true, .originalValidityProofPreserved=true}; }
JournalRecord testRecord(ProtectionMode mode) {
    JournalRecord r; r.mode=mode; r.modeExplicitlyChosen=true; r.phase=ProtectionPhase::OnlineProtected;
    r.owner={.principalDigest=testDigest(10U),.logonDigest=testDigest(20U),.authorizationEpoch=5U};
    r.generation={.machineSessionId=testSession(),.value=40U}; r.generationFloor=39U;
    r.capabilities={.status=true,.mode=true,.normalPause=true,.ownerReattach=true,.guardedEngineAvailable=true};
    r.clockAnchor=testClock(); return r;
}
class MaintenanceMemoryIo final : public IWindowsProtectionStateFileIo {
public:
    bool failCapsuleRetirement=false;
    WindowsProtectionStateFileIoError lock() override { return WindowsProtectionStateFileIoError::None; }
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile file,std::size_t maximum) override {
        const auto& slot=files[static_cast<unsigned>(file)-1U];
        if (!slot) return {.error=WindowsProtectionStateFileIoError::NotFound};
        if (slot->size()>maximum) return {.error=WindowsProtectionStateFileIoError::Oversize};
        return {.bytes=*slot};
    }
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile file,std::span<const std::uint8_t> bytes) override {
        files[static_cast<unsigned>(file)-1U]=std::vector<std::uint8_t>(bytes.begin(),bytes.end());
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileRead readReplacementSessionProtected(std::size_t maximum) override
    { return readProtected(WindowsProtectionStateFile::ReplacementSession,maximum); }
    WindowsProtectionStateFileIoError writeReplacementSessionProtected(std::span<const std::uint8_t> bytes) override
    { if(failCapsuleRetirement && bytes.size()==9U && bytes.back()==0U)return WindowsProtectionStateFileIoError::StorageFailure;
      return writeAtomicProtected(WindowsProtectionStateFile::ReplacementSession,bytes); }
    WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum) override
    { return readProtected(WindowsProtectionStateFile::OwnerStop,maximum); }
    WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t> bytes) override
    { return writeAtomicProtected(WindowsProtectionStateFile::OwnerStop,bytes); }
    std::array<std::optional<std::vector<std::uint8_t>>,4U> files;
};
class MaintenanceLifetime final : public IDiagnosticActorLifetime { bool alive() const noexcept override { return true; } };
class MaintenanceNative final : public IWindowsProtectionCoordinatorNative {
public:
    ClockSample clock=testClock(); unsigned resumes=0U;
    WindowsProtectionObservation observation{.state=WindowsProtectionObservedState::CleanOpen};
    ClockSample trustedClock() override { return clock; }
    WindowsProtectionObservation observeProtection() override { return observation; }
    bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>&) override { return true; }
    WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>&) override { return {.proof=testSelectionProof()}; }
    ConnectionReadinessEvidence readinessEvidence() override { return {.engineAccepted=true,.nativeHandshakeFresh=true,.peerRxObserved=true}; }
    ProtectionError armAndObserveBlock(const Generation&) override { observation={.state=WindowsProtectionObservedState::OwnedGuarded,.preexistingGuard=true,.nativeOwnedGuard=true};return ProtectionError::None; }
    ProtectionError stopAllAndProveClean(ProtectionReleaseReason,const Generation&) override { return ProtectionError::None; }
    ProtectionError releaseOwnedGuard(ProtectionReleaseReason,const Generation&) override { observation={.state=WindowsProtectionObservedState::CleanOpen};return ProtectionError::None; }
    ProtectionError resumeOriginalSelection(const SelectionReference&,const Generation&) override { ++resumes;return ProtectionError::None; }
};
std::wstring scriptInternalCommand(const std::filesystem::path& root) {
    std::ifstream stream(root/"scripts/provision-agent.ps1");
    const std::string text((std::istreambuf_iterator<char>(stream)),{});
    const auto begin=text.find("function Invoke-InstalledStandbyCleanupCommand {");
    const auto finish=text.find("\nfunction ",begin+1U);
    check(begin!=std::string::npos && finish!=std::string::npos,"cannot locate production maintenance caller");
    const auto command=text.find("@('--prepare-",begin);
    check(command<finish,"production caller does not contain fixed maintenance command");
    const auto close=text.find("')",command+3U);
    const auto verb=text.substr(command+3U,close-(command+3U));
    return {verb.begin(),verb.end()};
}
void exercise(const std::wstring& command,ProtectionMode mode,bool internal,bool priorStop) {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner; WindowsProtectionStateStore seed(ioOwner); auto before=testRecord(mode);
    if (priorStop) {
        auto historical=before; historical.generation.value=20U; historical.generationFloor=19U;
        const auto prepared=prepareWindowsProtectionUninstallIntent(historical,ProtectionReleaseReason::AdministrativeRecovery,WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
        const auto completed=prepared ? completeWindowsProtectionUninstallIntent(*prepared,true,false,WindowsProtectionMaintenanceOrigin::ExternalAdministrative) : std::nullopt;
        check(completed.has_value(),"historical genuine owner Stop fixture refused");
        before=*completed; before.phase=ProtectionPhase::OnlineProtected; before.generation.value=40U; before.generationFloor=39U;
    }
    const auto originalWatermark=lastExplicitOwnerStopGeneration(before);
    check(seed.saveRecord(before,{}).saved(),"connected fixture durable seed refused");
    unsigned nativeCalls=0U;
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[&] {
        ++nativeCalls; WindowsProtectionStateStore view(ioOwner); const auto prepared=view.load();
        check(prepared.loaded() && windowsProtectionMaintenanceReleaseRequested(*prepared.record),"native cleanup ran before typed durable preparation");
        check(internal ? lastExplicitOwnerStopGeneration(*prepared.record)==originalWatermark
                       : lastExplicitOwnerStopGeneration(*prepared.record)==prepared.record->generation,
            "internal replacement advanced owner-Stop watermark before native cleanup");
        return WindowsStandbyRollbackCleanupResult{};
    }};
    MaintenanceDispatchTest=&boundary;
    std::wstring image=L"inert-maintenance-dispatch"; auto mutableCommand=command;
    wchar_t* args[]={image.data(),mutableCommand.data()};
    const auto result=devourMaintenanceServiceMain(2,args);
    MaintenanceDispatchTest=nullptr;
    check(result==0,"real command dispatch rejected maintenance (exit "+std::to_string(result)+")");
    check(nativeCalls==1U,"native cleanup was not executed exactly once");
    WindowsProtectionStateStore restartedStore(ioOwner); const auto after=restartedStore.load();
    check(after.loaded() && after.record->phase==ProtectionPhase::IdleOpen,"maintenance did not durably complete before restart");
    check(internal ? lastExplicitOwnerStopGeneration(*after.record)==originalWatermark
                   : lastExplicitOwnerStopGeneration(*after.record)==after.record->generation,
        "restarted maintenance watermark has wrong origin");
    MaintenanceNative native;
    WindowsProtectionCoordinator coordinator(restartedStore,native,{.machineSessionId=testSession(),.defaultMode=mode});
    check(coordinator.initialize().initialized,"coordinator restart initialization refused");
    LocalAgentWireRequest connect; connect.command=LocalAgentCommand::ConnectSession;
    connect.context={.requestId="maintenance-restart-connect",.deadlineUnixMilliseconds=1234U,.idempotencyKey="maintenance-restart-key"};
    connect.sessionSelection=LocalAgentSessionSelection{.profileId="11111111-1111-4111-8111-111111111111",.deviceId="22222222-2222-4222-8222-222222222222",.manifestVersion=4U,.candidateId="33333333-3333-4333-8333-333333333333"};
    connect.connectAuthority=before.generation;
    unsigned connects=0U;
    const auto response=coordinator.handle(DiagnosticActorTestFixture::forRecord(before,std::make_shared<MaintenanceLifetime>()),connect,coordinator.captureGeneration(),[&] {
        ++connects; return LocalAgentWireResponse{.session=LocalAgentSessionResult{}};
    });
    if (internal) check(connects==1U && response.session && response.session->succeeded(),"internal replacement revoked prior authority at restarted coordinator");
    else check(connects==0U && response.protection && response.protection->error==ProtectionError::StaleGeneration,"external maintenance admitted revoked prior authority");
    std::wcout<<L"PASS "<<command<<L" mode="<<static_cast<unsigned>(mode)<<L" internal="<<internal<<L" priorStop="<<priorStop<<L" native="<<nativeCalls<<L" connects="<<connects<<L'\n';
}
void upgradeRestoresThroughRealDispatch(ProtectionMode mode) {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner; WindowsProtectionStateStore seed(ioOwner); auto before=testRecord(mode);
    before.phase=ProtectionPhase::IdleOpen;
    check(seed.saveRecord(before,{}).saved(),"upgrade seed refused");
    MaintenanceNative oldNative; WindowsProtectionCoordinator old(seed,oldNative,{.machineSessionId=testSession(),.defaultMode=mode});
    const auto oldInitialized=old.initialize();check(oldInitialized.initialized,"old installed coordinator refused");
    LocalAgentWireRequest connect;connect.command=LocalAgentCommand::ConnectSession;
    connect.context={.requestId="upgrade-old-connect",.deadlineUnixMilliseconds=1234U,.idempotencyKey="upgrade-old-connect-key"};
    connect.sessionSelection=LocalAgentSessionSelection{.profileId="11111111-1111-4111-8111-111111111111",.deviceId="22222222-2222-4222-8222-222222222222",.manifestVersion=4U,.candidateId="33333333-3333-4333-8333-333333333333"};
    connect.connectAuthority=oldInitialized.record.generation;
    const auto connected=old.handle(DiagnosticActorTestFixture::forRecord(before,std::make_shared<MaintenanceLifetime>()),connect,old.captureGeneration(),[] {return LocalAgentWireResponse{.session=LocalAgentSessionResult{}};});
    check(connected.session && connected.session->succeeded(),"OLD installed real Connect dispatch failed");
    before=old.snapshot().record;
    check(before.phase==ProtectionPhase::OnlineProtected && before.resumeSelection && !before.recoveryDeadlineElapsedMs,
        "OLD installed ordinary Online request fixture did not complete readiness");
    unsigned cleanupCalls=0U;
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[&] {++cleanupCalls;return WindowsStandbyRollbackCleanupResult{};},.servicesStopped=false};
    MaintenanceDispatchTest=&boundary;
    const auto dispatch=[&](const wchar_t* verb) {std::wstring image=L"inert-upgrade-dispatch",command=verb; wchar_t* args[]={image.data(),command.data()};return devourMaintenanceServiceMain(2,args);};
    check(dispatch(L"--capture-internal-replacement-state")==0,"incoming capture before OLD agent stop was declined");
    check(dispatch(L"--prepare-internal-replacement-state")==11,"maintenance crossed OLD running service barrier");
    // Immutable deployed .37 does this on graceful SCM Stop. It is deliberately
    // outside incoming preparation and destroys restart authority before cleanup.
    check(old.recordOrderlyServiceStop(),"old installed orderly stop marker failed");
    (void)old.stopForService(false);
    boundary.servicesStopped=true;
    check(dispatch(L"--prepare-internal-replacement-state")==0,"incoming replacement cleanup refused");
    MaintenanceDispatchTest=nullptr;
    WindowsProtectionStateStore restartedStore(ioOwner); MaintenanceNative native;native.clock.bootElapsedMs+=65'000U;
    WindowsProtectionCoordinator restarted(restartedStore,native,{.machineSessionId=testSession(),.defaultMode=mode});
    const auto initialized=restarted.initialize(); check(initialized.initialized,"new coordinator initialization refused");
    const auto restored=restarted.restoreConnectionAfterUnexpectedRestart(initialized.record.generation);
    check(restored.error==ProtectionError::None && (restored.record.phase==ProtectionPhase::ConnectingProtected || restored.record.phase==ProtectionPhase::OnlineProtected),
        "connected OLD installed agent -> real incoming preparation -> new agent did not automatically restore mode="+std::to_string(static_cast<unsigned>(mode))+
        " initializedPhase="+std::to_string(static_cast<unsigned>(initialized.record.phase))+" restoredPhase="+std::to_string(static_cast<unsigned>(restored.record.phase))+
        " error="+std::to_string(static_cast<unsigned>(restored.error))+" decision="+std::to_string(restored.automaticRestoreDecision)+" resumes="+std::to_string(native.resumes));
    check(cleanupCalls==1U,"upgrade cleanup did not execute once");
    check(native.resumes==1U,"upgrade never reached real automatic native Resume boundary");
    // Cached action and final provisioning may both Stop an already restored
    // service. They must carry the same requested selection through each pass.
    {
        MaintenanceDispatchTest=&boundary;
        check(dispatch(L"--capture-internal-replacement-state")==0,"repeat provisioning capture failed");
        const auto recaptured=restartedStore.loadReplacementSession();
        check(recaptured.record.has_value(),"repeat provisioning did not capture requested selection phase="+std::to_string(static_cast<unsigned>(restored.record.phase)));
        check(restarted.recordOrderlyServiceStop(),"repeat provisioning orderly stop failed");
        (void)restarted.stopForService(false);
        const auto preRepeat=restartedStore.load();
        check(dispatch(L"--prepare-internal-replacement-state")==0,"repeat provisioning maintenance failed");
        const auto postRepeat=restartedStore.load();
        if(postRepeat.loaded()) {
            std::cerr<<"REPEAT captureGen="<<recaptured.record->generation.value<<" capturePhase="<<static_cast<unsigned>(recaptured.record->phase)
                <<" captureRetained="<<retainsReconnectProtection(*recaptured.record)<<" preGen="<<preRepeat.record->generation.value<<" postGen="<<postRepeat.record->generation.value
                <<" postPhase="<<static_cast<unsigned>(postRepeat.record->phase)<<" postRetained="<<retainsReconnectProtection(*postRepeat.record)<<'\n';
            for(std::size_t i=0U;i<preRepeat.record->idempotencyReceiptCount;++i){const auto& r=preRepeat.record->idempotencyReceipts[i];std::cerr<<"PRE receipt="<<static_cast<unsigned>(r.command)<<" gen="<<r.generation.value<<" deadline="<<r.deadlineElapsedMs<<" complete="<<r.completed<<'\n';}
            for(std::size_t i=0U;i<postRepeat.record->idempotencyReceiptCount;++i){const auto& r=postRepeat.record->idempotencyReceipts[i];std::cerr<<"POST receipt="<<static_cast<unsigned>(r.command)<<" gen="<<r.generation.value<<" deadline="<<r.deadlineElapsedMs<<" complete="<<r.completed<<'\n';}
        }
        MaintenanceDispatchTest=nullptr;
        // The next process uses a fresh coordinator and no client Connect.
        MaintenanceNative repeatedNative;repeatedNative.clock=native.clock;
        WindowsProtectionCoordinator repeated(restartedStore,repeatedNative,{.machineSessionId=testSession(),.defaultMode=mode});
        const auto ready=repeated.initialize();
        const auto again=repeated.restoreConnectionAfterUnexpectedRestart(ready.record.generation);
        check(repeatedNative.resumes==1U && again.error==ProtectionError::None,"cached/final provisioning lost captured restore intent mode="+std::to_string(static_cast<unsigned>(mode))+
            " initializedPhase="+std::to_string(static_cast<unsigned>(ready.record.phase))+" restoredPhase="+std::to_string(static_cast<unsigned>(again.record.phase))+
            " error="+std::to_string(static_cast<unsigned>(again.error))+" decision="+std::to_string(again.automaticRestoreDecision)+" resumes="+std::to_string(repeatedNative.resumes));
    }
    std::cout<<"PASS OLD installed orderly stop -> real incoming replacement -> automatic service restore mode="<<static_cast<unsigned>(mode)<<'\n';
}

void upgradeRevocationThroughRealDispatch(ProtectionMode mode, unsigned scenario) {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner;WindowsProtectionStateStore store(ioOwner);auto before=testRecord(mode);before.resumeSelection=testSelectionProof();
    check(store.saveRecord(before,{}).saved(),"revocation seed failed");
    std::function<void()> duringCleanup;
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[&] {if(duringCleanup)duringCleanup();return WindowsStandbyRollbackCleanupResult{};}};
    MaintenanceDispatchTest=&boundary;
    const auto dispatch=[&](const wchar_t* verb) {std::wstring image=L"inert-revocation-dispatch",command=verb;wchar_t* args[]={image.data(),command.data()};return devourMaintenanceServiceMain(2,args);};
    const auto ownerStop=[&](bool leafOnly) {
        ProtectionCommand stop{.kind=ProtectionCommandKind::Release,.actor={.identity=before.owner,.processOwnerKey=testDigest(95U),.authenticated=true},
            .expected=before.generation,.idempotency={.keyDigest=testDigest(96U),.requestDigest=testDigest(97U)},.releaseReason=ProtectionReleaseReason::ExplicitOwnerRelease};
        auto stopped=reduceProtection(before,stop,testClock());check(stopped.error==ProtectionError::None && stopped.record.pendingTransition,"owner Stop reducer refused");
        check(retainExplicitOwnerStopMarker(stopped.record),"owner Stop watermark failed");
        check(store.writeOwnerStop({.earliestConnection=before.generation,.latestConnection=before.generation,.releasedRecord=stopped.record})==WindowsProtectionStateStoreError::None,"owner Stop independent leaf failed");
        if(!leafOnly)check(store.saveRecord(stopped.record,store.load().stamp).saved(),"owner Stop journal failed");
    };
    if(scenario==0U)ownerStop(false);
    check(dispatch(L"--capture-internal-replacement-state")==0,"revocation capture failed");
    if(scenario==1U)ownerStop(false);
    if(scenario==2U)ownerStop(true);
    if(scenario==3U || scenario==4U || scenario==9U) {
        auto changed=before;++changed.generation.value;changed.generationFloor=before.generation.value;
        if(scenario==3U)changed.pendingTransition=PendingTransition{.command=ProtectionCommandKind::ConnectIntent,
            .targetPhase=ProtectionPhase::ConnectingProtected,.waitingFor=StageKind::Persist,
            .idempotency={.keyDigest=testDigest(101U),.requestDigest=testDigest(102U)}};
        else check(retainProtectionReceipt(changed,{.idempotency={.keyDigest=testDigest(103U),.requestDigest=testDigest(104U)},
            .generation=changed.generation,.command=ProtectionCommandKind::ConnectIntent,.result=ProtectionError::RecoveryRequired,
            .deadlineElapsedMs=scenario==9U ? ReleasedReconnectDeadline : 0U,.responseDigest=testDigest(105U),.completed=true}),"failed B admission receipt fixture refused");
        if(scenario==9U){changed.resumeSelection.reset();changed.phase=ProtectionPhase::IdleOpen;}
        check(store.saveRecord(changed,store.load().stamp).saved(),"newer B durable request failed");
    }
    if(scenario==5U)check(dispatch(L"--prepare-maintenance-state")==0,"external maintenance refused");
    if(scenario==6U)check(dispatch(L"--recover-owned-protection")==0,"administrative recovery refused");
    if(scenario==7U)check(dispatch(L"--prepare-protection-uninstall")==0,"uninstall refused");
    bool lateStopWritten=false;
    if(scenario==8U)duringCleanup=[&] {if(!lateStopWritten){ownerStop(true);lateStopWritten=true;}};
    check(dispatch(L"--prepare-internal-replacement-state")==0,"replacement after revocation refused");
    MaintenanceDispatchTest=nullptr;
    MaintenanceNative native;WindowsProtectionCoordinator restarted(store,native,{.machineSessionId=testSession(),.defaultMode=mode});
    const auto initialized=restarted.initialize();check(initialized.initialized,"revoked restart initialization failed");
    const auto restored=restarted.restoreConnectionAfterUnexpectedRestart(initialized.record.generation);
    check(native.resumes==0U && restored.record.phase!=ProtectionPhase::ConnectingProtected && restored.record.phase!=ProtectionPhase::OnlineProtected,
        "revoked or superseded capsule resurrected original session");
    if(scenario<=2U || scenario==8U) {
        check(lastExplicitOwnerStopGeneration(restored.record).has_value(),"replacement lost durable owner Stop watermark");
        LocalAgentWireRequest stale;stale.command=LocalAgentCommand::ConnectSession;
        stale.context={.requestId="stale-upgrade-owner",.deadlineUnixMilliseconds=1234U,.idempotencyKey="stale-upgrade-owner-key"};
        stale.sessionSelection=LocalAgentSessionSelection{.profileId="11111111-1111-4111-8111-111111111111",.deviceId="22222222-2222-4222-8222-222222222222",.manifestVersion=4U,.candidateId="33333333-3333-4333-8333-333333333333"};
        stale.connectAuthority=before.generation;unsigned connects=0U;
        const auto denied=restarted.handle(DiagnosticActorTestFixture::forRecord(before,std::make_shared<MaintenanceLifetime>()),stale,restarted.captureGeneration(),[&] {++connects;return LocalAgentWireResponse{.session=LocalAgentSessionResult{}};});
        check(connects==0U && denied.protection && denied.protection->error==ProtectionError::StaleGeneration,"owner Stop lost stale client Connect revocation after replacement");
    }
    std::cout<<"PASS replacement revocation mode="<<static_cast<unsigned>(mode)<<" scenario="<<scenario<<'\n';
}

void consumedHandoffSurvivesReceiptPressure() {
    auto record=testRecord(ProtectionMode::NoBlocking);record.generation.value=100U;record.generationFloor=99U;
    const IdempotencyReceipt consumed{.idempotency={.keyDigest=testDigest(110U),.requestDigest=testDigest(111U)},
        .generation={.machineSessionId=testSession(),.value=40U},.command=ProtectionCommandKind::StartupObserved,
        .deadlineElapsedMs=ReplacementSessionConsumedDeadline,.completed=true};
    check(retainProtectionReceipt(record,consumed),"consumed floor seed failed");
    for(unsigned i=0U;i<80U;++i) {
        check(retainProtectionReceipt(record,{.idempotency={.keyDigest=testDigest(static_cast<std::uint8_t>(120U+i)),.requestDigest=testDigest(112U)},
            .generation={.machineSessionId=testSession(),.value=60U+i%20U},.command=ProtectionCommandKind::SetMode,.completed=true}),"ordinary receipt pressure failed");
        check(std::any_of(record.idempotencyReceipts.begin(),record.idempotencyReceipts.begin()+record.idempotencyReceiptCount,
            [&](const auto& receipt){return protectionReceiptCarriesLatestReplacementConsumed(record,receipt);}),"receipt pressure evicted consumed handoff anti-replay floor");
    }
    // All other slots are non-completed and therefore pinned. Admission must
    // refuse before native effects when the consumed floor is the only older slot.
    for(std::size_t i=0U;i<record.idempotencyReceiptCount;++i)
        if(!protectionReceiptCarriesLatestReplacementConsumed(record,record.idempotencyReceipts[i]))record.idempotencyReceipts[i].completed=false;
    ProtectionCommand change{.kind=ProtectionCommandKind::SetMode,.actor={.identity=record.owner,.processOwnerKey=testDigest(113U),.authenticated=true},
        .expected=record.generation,.idempotency={.keyDigest=testDigest(114U),.requestDigest=testDigest(115U)},.requestedMode=ProtectionMode::Strict};
    const auto refused=reduceProtection(record,change,testClock());
    check(refused.error==ProtectionError::Overflow && refused.effectCount==0U,"reducer admitted mutation by counting consumed anti-replay floor as evictable");
    std::cout<<"PASS consumed handoff survives 80 receipts and full-cache admission refuses before effects\n";
}

void capsuleRetirementFailureCannotReplay() {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner;WindowsProtectionStateStore store(ioOwner);auto before=testRecord(ProtectionMode::NoBlocking);before.resumeSelection=testSelectionProof();
    check(store.saveRecord(before,{}).saved(),"replay seed failed");
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[] {return WindowsStandbyRollbackCleanupResult{};}};
    MaintenanceDispatchTest=&boundary;
    const auto dispatch=[&](const wchar_t* verb) {std::wstring image=L"inert-replay-dispatch",command=verb;wchar_t* args[]={image.data(),command.data()};return devourMaintenanceServiceMain(2,args);};
    check(dispatch(L"--capture-internal-replacement-state")==0,"replay capture failed");
    const auto activeCapsule=io.files[3U];io.failCapsuleRetirement=true;
    check(dispatch(L"--prepare-internal-replacement-state")==20,"failed capsule retirement was silently accepted");
    check(io.files[3U]==activeCapsule,"retirement fault did not preserve active replay capsule");
    const auto imported=store.load();check(imported.loaded(),"authenticated imported state missing after retirement fault");
    check(std::any_of(imported.record->idempotencyReceipts.begin(),imported.record->idempotencyReceipts.begin()+imported.record->idempotencyReceiptCount,
        [&](const auto& receipt){return protectionReceiptCarriesLatestReplacementConsumed(*imported.record,receipt);}),"import lacked durable consumed floor before failed retirement");
    io.failCapsuleRetirement=false;
    check(dispatch(L"--prepare-internal-replacement-state")==0,"retry after failed retirement refused safe cleanup");
    MaintenanceDispatchTest=nullptr;
    MaintenanceNative native;WindowsProtectionCoordinator restarted(store,native,{.machineSessionId=testSession()});
    const auto ready=restarted.initialize();(void)restarted.restoreConnectionAfterUnexpectedRestart(ready.record.generation);
    check(native.resumes==0U,"active ciphertext replay after retirement failure created a second restore");
    std::cout<<"PASS failed capsule retirement retains consumed floor and active capsule cannot replay\n";
}

void replacementNeverExtendsExistingNormalDeadline() {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner;WindowsProtectionStateStore store(ioOwner);auto before=testRecord(ProtectionMode::Normal);before.resumeSelection=testSelectionProof();
    before.phase=ProtectionPhase::RecoveryProtected;before.recoveryDeadlineElapsedMs=before.clockAnchor.bootElapsedMs+NormalUnreadyWindowMilliseconds;
    check(retainProtectionReceipt(before,{.idempotency={.keyDigest=testDigest(116U),.requestDigest=testDigest(117U)},.generation=before.generation,
        .command=ProtectionCommandKind::ConnectIntent,.deadlineElapsedMs=RetainedReconnectDeadline,.completed=true}),"finite Normal deadline seed receipt failed");
    check(store.saveRecord(before,{}).saved(),"finite Normal deadline seed failed");
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[] {return WindowsStandbyRollbackCleanupResult{};}};MaintenanceDispatchTest=&boundary;
    const auto dispatch=[&](const wchar_t* verb) {std::wstring image=L"inert-deadline-dispatch",command=verb;wchar_t* args[]={image.data(),command.data()};return devourMaintenanceServiceMain(2,args);};
    check(dispatch(L"--capture-internal-replacement-state")==0 && dispatch(L"--prepare-internal-replacement-state")==0,"finite deadline replacement failed");
    MaintenanceDispatchTest=nullptr;
    const auto imported=store.load();check(imported.loaded() && imported.record->recoveryDeadlineElapsedMs==before.recoveryDeadlineElapsedMs,"replacement refreshed existing Normal deadline");
    MaintenanceNative native;native.clock.bootElapsedMs+=65'000U;WindowsProtectionCoordinator restarted(store,native,{.machineSessionId=testSession(),.defaultMode=ProtectionMode::Normal});
    const auto ready=restarted.initialize();(void)restarted.restoreConnectionAfterUnexpectedRestart(ready.record.generation);
    check(native.resumes==0U,"expired captured Normal recovery deadline revived during replacement");
    std::cout<<"PASS replacement preserves original unready Normal deadline and expiry denies Resume\n";
}

void oldNormalTerminalCertificateDoesNotRevokeCapturedOnline() {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner;WindowsProtectionStateStore store(ioOwner);auto before=testRecord(ProtectionMode::Normal);before.resumeSelection=testSelectionProof();
    check(store.saveRecord(before,{}).saved(),"old terminal certificate seed failed");
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[] {return WindowsStandbyRollbackCleanupResult{};}};MaintenanceDispatchTest=&boundary;
    const auto dispatch=[&](const wchar_t* verb) {std::wstring image=L"inert-old-terminal-dispatch",command=verb;wchar_t* args[]={image.data(),command.data()};return devourMaintenanceServiceMain(2,args);};
    check(dispatch(L"--capture-internal-replacement-state")==0,"Online capture before old terminal failed");
    auto oldTickNow=std::chrono::steady_clock::time_point{std::chrono::seconds(100)};
    MaintenanceNative oldNative;WindowsProtectionCoordinator old(store,oldNative,{.machineSessionId=testSession(),.defaultMode=ProtectionMode::Normal,
        .cleanupRetryNow=[&] {return oldTickNow;}});
    check(old.initialize().initialized,"old Normal requested recovery initialization failed");
    oldNative.clock.bootElapsedMs+=65'000U;oldTickNow+=std::chrono::seconds(65);(void)old.tick();
    // Ordinary terminal cleanup subsequently advances the main floor beyond
    // this independent certificate. Inspect the authenticated raw leaf, the
    // exact input the incoming replacement reader must understand.
    const auto& certificateBytes=io.files[2U];
    check(certificateBytes && certificateBytes->size()>25U,"old finite budget did not publish independent terminal leaf");
    const auto terminal=decodeProtectionJournal(std::span<const std::uint8_t>(*certificateBytes).subspan(25U));
    check(terminal.error==ProtectionError::None && windowsProtectionNormalTerminalRelease(terminal.record),"old finite budget did not publish authentic terminal certificate");
    check(dispatch(L"--prepare-internal-replacement-state")==0,"incoming preparation mistook Normal terminal certificate for owner Stop");
    MaintenanceDispatchTest=nullptr;
    MaintenanceNative native;native.clock=oldNative.clock;WindowsProtectionCoordinator restarted(store,native,{.machineSessionId=testSession(),.defaultMode=ProtectionMode::Normal});
    const auto ready=restarted.initialize();const auto restored=restarted.restoreConnectionAfterUnexpectedRestart(ready.record.generation);
    check(native.resumes==1U && restored.error==ProtectionError::None,"old internal Normal terminal certificate revoked positively captured Online intent");
    check(!lastExplicitOwnerStopGeneration(restored.record),"Normal terminal certificate fabricated owner Stop watermark");
    std::cout<<"PASS old Normal terminal certificate preserves captured Online bridge without inventing owner Stop\n";
}

void retainedBootstrapReplacement(ProtectionMode mode,ProtectionPhase phase,bool externalOrderly=false) {
    auto ioOwner=std::make_shared<MaintenanceMemoryIo>(); auto& io=*ioOwner;WindowsProtectionStateStore store(ioOwner);auto before=testRecord(mode);before.phase=phase;before.resumeSelection=testSelectionProof();
    if(mode==ProtectionMode::Normal)before.recoveryDeadlineElapsedMs=before.clockAnchor.bootElapsedMs+NormalUnreadyWindowMilliseconds;
    check(retainProtectionReceipt(before,{.idempotency={.keyDigest=testDigest(118U),.requestDigest=testDigest(119U)},.generation=before.generation,
        .command=ProtectionCommandKind::ConnectIntent,.deadlineElapsedMs=RetainedReconnectDeadline,.completed=true}),"bootstrap retained fixture failed");
    if(externalOrderly)check(retainProtectionReceipt(before,{.idempotency={.keyDigest=testDigest(120U),.requestDigest=testDigest(121U)},.generation=before.generation,
        .command=ProtectionCommandKind::StartupObserved,.deadlineElapsedMs=OrderlyServiceStopDeadline,.completed=true}),"external orderly marker fixture failed");
    check(store.saveRecord(before,{}).saved(),"bootstrap replacement seed failed");
    MaintenanceDispatchTestBoundary boundary{.stateIo=&io,.cleanup=[] {return WindowsStandbyRollbackCleanupResult{};}};MaintenanceDispatchTest=&boundary;
    const auto dispatch=[&](const wchar_t* verb) {std::wstring image=L"inert-bootstrap-dispatch",command=verb;wchar_t* args[]={image.data(),command.data()};return devourMaintenanceServiceMain(2,args);};
    check(dispatch(L"--capture-internal-replacement-state")==0,"retained bootstrap capture failed");
    check(store.loadReplacementSession().record.has_value()!=externalOrderly,"capture lost live startup intent or revived preexisting external orderly Stop");
    check(dispatch(L"--prepare-internal-replacement-state")==0,"retained bootstrap incoming cleanup failed");MaintenanceDispatchTest=nullptr;
    MaintenanceNative native;native.clock.bootElapsedMs+=1'000U;WindowsProtectionCoordinator restarted(store,native,{.machineSessionId=testSession(),.defaultMode=mode});
    const auto ready=restarted.initialize();const auto restored=restarted.restoreConnectionAfterUnexpectedRestart(ready.record.generation);
    check(externalOrderly ? native.resumes==0U : (native.resumes==1U && restored.error==ProtectionError::None),
        "retained bootstrap replacement incorrectly restored or declined mode="+std::to_string(static_cast<unsigned>(mode))+" phase="+std::to_string(static_cast<unsigned>(phase))+
        " decision="+std::to_string(restored.automaticRestoreDecision));
    std::cout<<"PASS retained bootstrap replacement mode="<<static_cast<unsigned>(mode)<<" phase="<<static_cast<unsigned>(phase)<<" externalOrderly="<<externalOrderly<<'\n';
}

}
int main(int argc,char** argv) {
    try {
        check(argc==2,"source directory required"); const auto internal=scriptInternalCommand(argv[1]);
        unsigned passed=0U,failed=0U;
        const auto run=[&](const std::string& name,const std::function<void()>& test) {
            try {test();++passed;}
            catch(const std::exception& error){MaintenanceDispatchTest=nullptr;++failed;std::cerr<<"CASE FAIL "<<name<<": "<<error.what()<<'\n';}
        };
        run("consumed-receipt-pressure",consumedHandoffSurvivesReceiptPressure);
        run("retirement-failure-replay",capsuleRetirementFailureCannotReplay);
        run("unready-Normal-deadline",replacementNeverExtendsExistingNormalDeadline);
        run("old-Normal-terminal-certificate",oldNormalTerminalCertificateDoesNotRevokeCapturedOnline);
        for(auto mode:{ProtectionMode::NoBlocking,ProtectionMode::Normal,ProtectionMode::Strict}) {
            const auto label="mode="+std::to_string(static_cast<unsigned>(mode));
            run("connected-replacement-repeat "+label,[&]{upgradeRestoresThroughRealDispatch(mode);});
            for(const auto phase:{ProtectionPhase::IdleOpen,ProtectionPhase::DisconnectedProtected,ProtectionPhase::ResumePreparing})
                run("bootstrap "+label+" phase="+std::to_string(static_cast<unsigned>(phase)),[&]{retainedBootstrapReplacement(mode,phase);});
            run("external-orderly "+label,[&]{retainedBootstrapReplacement(mode,ProtectionPhase::IdleOpen,true);});
            for(unsigned scenario=0U;scenario<10U;++scenario)
                run("revocation "+label+" scenario="+std::to_string(scenario),[&]{upgradeRevocationThroughRealDispatch(mode,scenario);});
            for(const bool priorStop:{false,true}) {
                run("legacy-internal "+label,[&]{exercise(internal,mode,true,priorStop);});
                run("legacy-external "+label,[&]{exercise(L"--prepare-maintenance-state",mode,false,priorStop);});
                run("legacy-recovery "+label,[&]{exercise(L"--recover-owned-protection",mode,false,priorStop);});
                run("legacy-uninstall "+label,[&]{exercise(L"--prepare-protection-uninstall",mode,false,priorStop);});
            }
        }
        std::cout<<"RESULT maintenance dispatch total="<<(passed+failed)<<" passed="<<passed<<" failed="<<failed<<" (original 24 assertions preserved)\n";
        return failed==0U ? 0 : 1;
    } catch(const std::exception& error) { std::cerr<<"FAIL maintenance dispatch: "<<error.what()<<'\n';return 1; }
}
