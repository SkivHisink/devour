#include "client/UpdatePrivilegedVerifierModel.h"
#include "client/UpdateStageAdoption.h"

#include <array>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void expect(bool condition, const std::string& message) { if (!condition) throw std::runtime_error(message); }
std::array<std::uint8_t, 32> digest(std::uint8_t seed)
{
    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i);
    return out;
}
devour::client::UpdateAuthorizationProvisioningContext context()
{ return {.machineRolloutId = "11111111-2222-3333-4444-555555555555", .lastTrustedUnixSeconds = 1800000000ULL}; }
class FakeBackend final : public devour::client::IUpdateAuthorizationBackend {
public:
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> floor;
    devour::client::UpdateAuthorizationBackendError lock() override { return devour::client::UpdateAuthorizationBackendError::None; }
    devour::client::UpdateAuthorizationBackendLoad readRecord(std::size_t) override
    { if (bytes.empty()) return {.error = devour::client::UpdateAuthorizationBackendError::NotFound}; return {.bytes = bytes, .error = devour::client::UpdateAuthorizationBackendError::None}; }
    devour::client::UpdateAuthorizationBackendLoad readFloor(std::size_t) override
    { if (floor.empty()) return {.error = devour::client::UpdateAuthorizationBackendError::NotFound}; return {.bytes = floor, .error = devour::client::UpdateAuthorizationBackendError::None}; }
    devour::client::UpdateAuthorizationBackendError writeRecordAtomic(std::span<const std::uint8_t> b) override
    { bytes.assign(b.begin(), b.end()); return devour::client::UpdateAuthorizationBackendError::None; }
    devour::client::UpdateAuthorizationBackendError writeFloorAtomic(std::span<const std::uint8_t> b) override
    { floor.assign(b.begin(), b.end()); return devour::client::UpdateAuthorizationBackendError::None; }
};
devour::client::UpdateReleaseManifest manifest()
{
    devour::client::UpdateReleaseManifest m;
    m.releaseSeq = 2;
    m.version = "0.3.47";
    m.channel = "stable";
    m.artifact.size = 10;
    m.artifact.sha256 = std::string(64, 'd');
    m.artifact.productCode = "11111111-2222-3333-4444-555555555555";
    m.artifact.upgradeCode = "3293ea6a-a489-504c-b448-46c35eb18fb8";
    m.artifact.productVersion = "0.3.47";
    m.canonicalUnsignedSha256 = digest(1);
    return m;
}
devour::client::UpdateAuthorizationReserveRequest request()
{
    return {.releaseSeq = 2, .manifestDigest = digest(1), .operationId = "op_12345678", .previousVersion = "0.3.46",
        .channel = "stable", .manifestBytes = {'{', '}'}, .artifactSourcePath = "C:/tmp/a.msi",
        .artifactDigest = digest(2), .callerPrincipalDigest = digest(3), .callerLogonDigest = digest(4)};
}
devour::client::UpdateVerifierEffects effects(bool unsafe = false, bool wrongMsi = false)
{
    devour::client::UpdateVerifierEffects e;
    e.loadPending = [](std::string_view op) {
        return std::optional<devour::client::UpdatePendingOperation>{{.operationId = std::string(op), .manifest = manifest(),
            .previousVersion = "0.3.46", .signedManifestBytes = {'{', '}'}, .artifactSourcePath = "C:/tmp/a.msi",
            .artifactDigest = digest(2), .callerPrincipalDigest = digest(3), .callerLogonDigest = digest(4)}};
    };
    e.machineState = [unsafe] { return devour::client::UpdateMachineStateSnapshot{.cleanOpen = !unsafe, .strictActive = unsafe}; };
    e.stageHeldSource = [](const auto& pending) {
        return std::optional<devour::client::UpdateStagedArtifact>{{.protectedPath = R"(C:\ProgramData\Devour\staged\a.msi)",
            .size = pending.manifest.artifact.size, .sha256 = pending.manifest.artifact.sha256}};
    };
    e.reverifyRelease = [](const auto&, const auto&) { return true; };
    e.readMsiIdentity = [wrongMsi](const auto&) {
        return std::optional<devour::client::UpdateMsiIdentity>{{.productCode = wrongMsi ? "aaaaaaaa-2222-3333-4444-555555555555" : "11111111-2222-3333-4444-555555555555",
            .upgradeCode = "3293ea6a-a489-504c-b448-46c35eb18fb8", .productVersion = "0.3.47", .arch = "x64"}};
    };
    e.installerRunningOrUnknown=[] {return false;};
    e.launchFixedMsiexec = [](const std::string& args, const std::function<bool(std::uint64_t,std::uint64_t)>& authorize) { return authorize(123U,456U) && args == R"(/i "C:\ProgramData\Devour\staged\a.msi" /passive /norestart)"; };
    return e;
}
void reservesBeforeFixedLaunch()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline failed");
    expect(store.prepare(request()).reserved(), "prepare failed");
    devour::client::UpdatePrivilegedVerifierModel model(store, effects());
    const auto result = model.verifyAndLaunch("op_12345678");
    expect(result.succeeded(), "verifier did not launch");
    expect(store.load().record.pendingPhase == devour::client::UpdateAuthorizationPhase::Installing, "floor not reserved before launch");
}
void rejectsUnsafeMachineAndWrongMsi()
{
    FakeBackend b1;
    devour::client::UpdateAuthorizationStore s1(b1);
    s1.initializeBaselineFromTrustedProvisioning(context(), false);
    s1.prepare(request());
    expect(devour::client::UpdatePrivilegedVerifierModel(s1, effects(true)).verifyAndLaunch("op_12345678").error == devour::client::UpdateVerifierError::UnsafeMachineState, "unsafe state accepted");
    FakeBackend b2;
    devour::client::UpdateAuthorizationStore s2(b2);
    s2.initializeBaselineFromTrustedProvisioning(context(), false);
    s2.prepare(request());
    expect(devour::client::UpdatePrivilegedVerifierModel(s2, effects(false, true)).verifyAndLaunch("op_12345678").error == devour::client::UpdateVerifierError::MsiIdentityMismatch, "wrong MSI accepted");
}
void rejectsDuplicateInstallAndStateChangeBeforeLaunch()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    store.initializeBaselineFromTrustedProvisioning(context(), false);
    store.prepare(request());
    devour::client::UpdatePrivilegedVerifierModel first(store, effects());
    expect(first.verifyAndLaunch("op_12345678").succeeded(), "initial launch failed");
    expect(devour::client::UpdatePrivilegedVerifierModel(store, effects()).verifyAndLaunch("op_12345678").error == devour::client::UpdateVerifierError::AuthorizationFailed, "duplicate installing launch accepted");
    FakeBackend b2;
    devour::client::UpdateAuthorizationStore s2(b2);
    s2.initializeBaselineFromTrustedProvisioning(context(), false);
    s2.prepare(request());
    auto e = effects();
    int calls = 0;
    e.machineState = [&calls] { ++calls; return devour::client::UpdateMachineStateSnapshot{.cleanOpen = calls < 3}; };
    bool launched = false;
    e.launchFixedMsiexec = [&launched](const std::string&, const std::function<bool(std::uint64_t,std::uint64_t)>& authorize) { launched = authorize(123U,456U); return launched; };
    expect(devour::client::UpdatePrivilegedVerifierModel(s2, e).verifyAndLaunch("op_12345678").error == devour::client::UpdateVerifierError::UnsafeMachineState, "state change before launch accepted");
    expect(!launched, "launched after unsafe state change");
}
void fixedMsiexecArgsRejectUnsafePaths()
{
    expect(devour::client::fixedMsiexecArgumentForUpdate(R"(C:\ProgramData\Devour\staged\a.msi)").has_value(), "safe path rejected");
    expect(!devour::client::fixedMsiexecArgumentForUpdate(R"(\\server\share\a.msi)"), "UNC path accepted");
    expect(!devour::client::fixedMsiexecArgumentForUpdate(R"(C:\ProgramData\Devour\a.msi:evil)"), "ADS path accepted");
    expect(!devour::client::fixedMsiexecArgumentForUpdate("C:\\ProgramData\\Devour\\bad\\\" /qn.msi"), "quoted option path accepted");
    expect(!devour::client::fixedMsiexecArgumentForUpdate("C:\\ProgramData\\Devour\\bad\r.msi"), "control path accepted");
}
void resumedFailureRequiresTupleReconciliation() {
    using namespace devour::client;
    FakeBackend backend;UpdateAuthorizationStore store(backend);
    store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());
    auto e=effects();e.installerWasResumed=[] {return true;};
    e.launchFixedMsiexec=[](const auto&,const auto& authorize){expect(authorize(123,456),"authorize");return false;};
    expect(UpdatePrivilegedVerifierModel(store,e).verifyAndLaunch("op_12345678").error==UpdateVerifierError::LaunchFailed,"terminal fake failure");
    expect(store.load().record.pendingPhase==UpdateAuthorizationPhase::Installing && store.load().record.installerProcessId==123,"lost possibly-resumed receipt");
    expect(store.markLaunchFailed("op_12345678",true)==UpdateAuthorizationStoreError::None,"reconciliation failure not recorded");
    expect(store.resumeFailed("op_12345678",true)==UpdateAuthorizationStoreError::Conflict,"possibly-resumed blind retry admitted");
    expect(store.complete({"op_12345678","0.3.47",digest(1),true,true,true,true,true,true})==UpdateAuthorizationStoreError::None,"actual installed tuple cannot reconcile failed resumed outcome");
}
void failedLaunchIsRecoverableWithoutFloorRollback() {
    using namespace devour::client;
    for(const bool authorizeFirst:{false,true}){
        FakeBackend backend;UpdateAuthorizationStore store(backend);
        store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());
        auto e=effects();e.installerWasResumed=[] {return false;};
        e.launchFixedMsiexec=[authorizeFirst](const auto&,const auto& authorize){if(authorizeFirst)expect(authorize(123,456),"authorize failed");return false;};
        const auto result=UpdatePrivilegedVerifierModel(store,e).verifyAndLaunch("op_12345678");
        expect(result.error==UpdateVerifierError::LaunchFailed,"fake launch unexpectedly succeeded");
        const auto failed=store.load();
        expect(failed.record.pendingPhase==UpdateAuthorizationPhase::FailedRecoverable && failed.record.authorizedFloor==2 && !failed.record.installerProcessId,"prelaunch failure left Installing or lowered floor");
        expect(store.resumeFailed("op_12345678",true)==UpdateAuthorizationStoreError::None,"exact failed retry unavailable");
        expect(UpdatePrivilegedVerifierModel(store,effects()).verifyAndLaunch("op_12345678").succeeded(),"reserved exact retry failed");
    }
}

void transactionalStageAdoptionAllowsExactRestaging() {
    using namespace devour::client;
    for(unsigned failure=0;failure<4;++failure) for(unsigned initial=0;initial<2;++initial) {
        int target=-1;std::string path;unsigned closes=0;
        try {
            expect(!adoptUpdateStageHandle(target,path,std::string("retained.msi"),42,-1,
                [failure](int){if(failure==3)throw std::runtime_error("read failed");return false;},
                [&](int h){expect(h==42,"wrong held handle closed");++closes;}),"bad retained artifact adopted");
        } catch(const std::runtime_error&) {expect(failure==3,"unexpected adoption exception");}
        expect(target==-1 && path.empty() && closes==1,"failed adoption retained stage handle/path");
        // Same instance: a correct source is staged after failed protection,
        // size, hash or read validation, then exact reservation binds to it.
        expect(adoptUpdateStageHandle(target,path,std::string(R"(C:\ProgramData\Devour\staged\a.msi)"),43,-1,
            [](int){return true;},[&](int){++closes;}),"exact restaging unavailable");
        FakeBackend backend;UpdateAuthorizationStore store(backend);
        store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());
        auto retained=request();retained.protectedStagedFilename=R"(C:\ProgramData\Devour\staged\corrupt.msi)";
        store.reserve(retained);
        if(initial)expect(store.markLaunchFailed("op_12345678",true,true)==UpdateAuthorizationStoreError::None,"retained failed seed refused");
        auto e=effects();e.stageHeldSource=[&](const auto& p){return std::optional<UpdateStagedArtifact>{{path,p.manifest.artifact.size,p.manifest.artifact.sha256}};};
        expect(UpdatePrivilegedVerifierModel(store,e).verifyAndLaunch("op_12345678").succeeded(),"new exact stage not launch-bound");
        expect(store.load().record.protectedStagedFilename==path,"reservation bound stale stage");
    }
}

void rejectsInconsistentVersionsBeforeReservation()
{
    using namespace devour::client;
    FakeBackend backend; UpdateAuthorizationStore store(backend);
    store.initializeBaselineFromTrustedProvisioning(context(), false); store.prepare(request());
    const auto before = store.load().record;
    auto e = effects(); const auto load = e.loadPending;
    unsigned stages = 0, launches = 0;
    e.loadPending = [load](std::string_view op) { auto pending = load(op); pending->manifest.version = "0.3.48"; return pending; };
    e.stageHeldSource = [&stages](const auto&) -> std::optional<UpdateStagedArtifact> { ++stages; return std::nullopt; };
    e.launchFixedMsiexec = [&launches](const auto&, const auto&) { ++launches; return false; };
    expect(UpdatePrivilegedVerifierModel(store, e).verifyAndLaunch("op_12345678").error == UpdateVerifierError::MsiIdentityMismatch,
        "inconsistent pending versions admitted");
    const auto after = store.load().record;
    expect(stages == 0 && launches == 0 && after.authorizedFloor == before.authorizedFloor && after.pendingPhase == before.pendingPhase,
        "inconsistent versions staged, launched, or advanced floor/latch");
}
void lateRefusalRequiresPositiveInstallerIdle() {
    using namespace devour::client;
    for(unsigned proof=0;proof<3;++proof) {
        FakeBackend backend;UpdateAuthorizationStore store(backend);
        store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());
        auto e=effects();unsigned snapshot=0;bool launched=false;
        e.machineState=[&]{++snapshot;return UpdateMachineStateSnapshot{.cleanOpen=snapshot<3,.strictActive=snapshot>=3};};
        e.launchFixedMsiexec=[&](const auto&,const auto&){launched=true;return false;};
        if(proof==0)e.installerRunningOrUnknown={};
        else e.installerRunningOrUnknown=[proof]{return proof==1;};
        expect(UpdatePrivilegedVerifierModel(store,e).verifyAndLaunch("op_12345678").error==UpdateVerifierError::UnsafeMachineState && !launched,"late refusal launched MSI");
        const auto after=store.load().record;
        expect(after.authorizedFloor==2 && after.pendingPhase==(proof==2 ? UpdateAuthorizationPhase::FailedRecoverable : UpdateAuthorizationPhase::FloorReserved),"late demotion lacked positive idle or changed floor");
    }
    for(bool missing : {false,true}) {
        FakeBackend backend;UpdateAuthorizationStore store(backend);
        store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());
        auto old=request();old.protectedStagedFilename=R"(C:\ProgramData\Devour\staged\corrupt.msi)";store.reserve(old);
        auto e=effects();bool launched=false;
        if(missing)e.installerRunningOrUnknown={};else e.installerRunningOrUnknown=[] {return true;};
        e.launchFixedMsiexec=[&](const auto&,const auto&){launched=true;return false;};
        expect(!UpdatePrivilegedVerifierModel(store,e).verifyAndLaunch("op_12345678").succeeded() && !launched &&
            store.load().record.pendingPhase==UpdateAuthorizationPhase::FloorReserved &&
            store.load().record.protectedStagedFilename==old.protectedStagedFilename,
            "restage changed retained binding without idle proof");
    }
}
void reservedEarlyRefusalsPreserveFloorAndReleaseMutationLatch() {
    using namespace devour::client;
    for(unsigned initial=0;initial<2;++initial) for(unsigned failure=0;failure<5;++failure) {
        FakeBackend backend; UpdateAuthorizationStore store(backend);
        store.initializeBaselineFromTrustedProvisioning(context(),false); store.prepare(request()); store.reserve(request());
        if(initial)expect(store.markLaunchFailed("op_12345678",true,true)==UpdateAuthorizationStoreError::None,"seed FailedRecoverable failed");
        auto e=effects(); bool launched=false;
        e.launchFixedMsiexec=[&](const auto&,const auto&){launched=true;return false;};
        switch(failure) {
        case 0:e.machineState=[] {return UpdateMachineStateSnapshot{.strictActive=true};};break;
        case 1:e.stageHeldSource=[](const auto&)->std::optional<UpdateStagedArtifact>{return {};};break;
        case 2:e.reverifyRelease=[](const auto&,const auto&){return false;};break;
        case 3:e.readMsiIdentity=[](const auto&)->std::optional<UpdateMsiIdentity>{return {};};break;
        case 4:e.reverifyRelease=[&](const auto&,const auto&){expect(store.load().record.pendingPhase==(initial?UpdateAuthorizationPhase::FailedRecoverable:UpdateAuthorizationPhase::FloorReserved),"retry eagerly reserved before policy verification");return false;};break;
        }
        const auto before=store.load().record;
        expect(!UpdatePrivilegedVerifierModel(store,e).verifyAndLaunch("op_12345678").succeeded() && !launched,"early refusal started MSI");
        const auto after=store.load().record;
        expect(after.pendingPhase==UpdateAuthorizationPhase::FailedRecoverable && after.authorizedFloor==2 &&
            after.pendingDigest==before.pendingDigest && after.pendingSeq==before.pendingSeq && after.operationId==before.operationId,
            "prelaunch refusal left latch or lost exact floor/evidence");
        expect(UpdatePrivilegedVerifierModel(store,effects()).verifyAndLaunch("op_12345678").succeeded(),"exact admitted retry unavailable");
    }
    FakeBackend backend; UpdateAuthorizationStore store(backend);
    store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());store.reserve(request());
    auto unknown=effects(true);unknown.installerRunningOrUnknown=[] {return true;};
    (void)UpdatePrivilegedVerifierModel(store,unknown).verifyAndLaunch("op_12345678");
    expect(store.load().record.pendingPhase==UpdateAuthorizationPhase::FloorReserved,"unknown active installer proof cleared reservation");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{{"reject inconsistent versions before reservation", rejectsInconsistentVersionsBeforeReservation}, {"transactional retained-stage restaging",transactionalStageAdoptionAllowsExactRestaging},{"late refusal positive Installer idle",lateRefusalRequiresPositiveInstallerIdle},{"early reserved refusals",reservedEarlyRefusalsPreserveFloorAndReleaseMutationLatch},{"resumed reconciliation",resumedFailureRequiresTupleReconciliation},{"recoverable prelaunch refusal",failedLaunchIsRecoverableWithoutFloorRollback},{"reserve launch", reservesBeforeFixedLaunch},
        {"reject unsafe", rejectsUnsafeMachineAndWrongMsi},
        {"duplicate/state change", rejectsDuplicateInstallAndStateChangeBeforeLaunch},
        {"fixed args", fixedMsiexecArgsRejectUnsafePaths}};
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& e) { std::cerr << "[FAIL] " << name << ": " << e.what() << '\n'; }
    }
    return passed == tests.size() ? 0 : 1;
}
