#include "client/UpdateAuthorizationStore.h"
#include "profile/OpenSslCrypto.h"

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
    bool failLock{false};
    bool failRecordWrite{false};
    bool failFloorWrite{false};
    bool failReadRecord{false};
    bool failReadFloor{false};
    bool throwReadRecord{false};
    bool corruptRecordReadbackAfterWrite{false};
    bool corruptNextRecordRead{false};
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> floor;
    unsigned locks{0};
    unsigned unlocks{0};
    unsigned recordWrites{0};
    unsigned floorWrites{0};
    devour::client::UpdateAuthorizationBackendError lock() override
    {
        if (failLock) return devour::client::UpdateAuthorizationBackendError::LockFailure;
        ++locks;
        return devour::client::UpdateAuthorizationBackendError::None;
    }
    void unlock() noexcept override { ++unlocks; }
    devour::client::UpdateAuthorizationBackendLoad readRecord(std::size_t) override
    {
        if (throwReadRecord) throw std::runtime_error("read record boom");
        if (failReadRecord) return {.error = devour::client::UpdateAuthorizationBackendError::StorageFailure};
        if (bytes.empty()) return {.error = devour::client::UpdateAuthorizationBackendError::NotFound};
        auto copy = bytes;
        if (corruptNextRecordRead && !copy.empty()) { copy.back() ^= 0x5aU; corruptNextRecordRead = false; }
        return {.bytes = copy, .error = devour::client::UpdateAuthorizationBackendError::None};
    }
    devour::client::UpdateAuthorizationBackendLoad readFloor(std::size_t) override
    {
        if (failReadFloor) return {.error = devour::client::UpdateAuthorizationBackendError::StorageFailure};
        if (floor.empty()) return {.error = devour::client::UpdateAuthorizationBackendError::NotFound};
        return {.bytes = floor, .error = devour::client::UpdateAuthorizationBackendError::None};
    }
    devour::client::UpdateAuthorizationBackendError writeRecordAtomic(std::span<const std::uint8_t> b) override
    {
        ++recordWrites;
        if (failRecordWrite) return devour::client::UpdateAuthorizationBackendError::StorageFailure;
        bytes.assign(b.begin(), b.end());
        if (corruptRecordReadbackAfterWrite) corruptNextRecordRead = true;
        return devour::client::UpdateAuthorizationBackendError::None;
    }
    devour::client::UpdateAuthorizationBackendError writeFloorAtomic(std::span<const std::uint8_t> b) override
    {
        ++floorWrites;
        if (failFloorWrite) return devour::client::UpdateAuthorizationBackendError::StorageFailure;
        floor.assign(b.begin(), b.end());
        return devour::client::UpdateAuthorizationBackendError::None;
    }
};
devour::client::UpdateAuthorizationReserveRequest request(std::string op = "op_12345678", std::uint64_t seq = 2)
{
    return {.releaseSeq = seq, .manifestDigest = digest(static_cast<std::uint8_t>(seq)), .operationId = std::move(op),
        .previousVersion = "0.3.46", .channel = "stable", .manifestBytes = {'{', '}'}, .artifactSourcePath = "C:/tmp/a.msi",
        .artifactDigest = digest(20), .callerPrincipalDigest = digest(30), .callerLogonDigest = digest(40)};
}
void expectBalanced(const FakeBackend& backend, const std::string& message)
{ expect(backend.locks == backend.unlocks, message + " lock/unlock mismatch"); }
void reservesFloorBeforeInstallAndRetriesExactly()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline init failed");
    expectBalanced(backend, "baseline");
    const auto prepared = store.prepare(request());
    expect(prepared.reserved() && prepared.record.authorizedFloor == 1U && prepared.record.pendingPhase == devour::client::UpdateAuthorizationPhase::PendingPrepared, "prepare advanced floor or failed");
    expectBalanced(backend, "prepare");
    const auto first = store.reserve(request());
    expect(first.reserved() && first.record.authorizedFloor == 2U, "reserve failed");
    expectBalanced(backend, "reserve");
    const auto again = store.reserve(request());
    expect(again.reserved() && again.idempotent, "exact retry was not idempotent");
    auto other = request("op_other123"); other.manifestDigest = digest(9);
    expect(store.reserve(other).error == devour::client::UpdateAuthorizationStoreError::Conflict, "different prepared request accepted");
    expectBalanced(backend, "reserve conflict");
}
void twoStoresOnSameBackendConflictForDifferentPendingOperation()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore first(backend);
    devour::client::UpdateAuthorizationStore second(backend);
    expect(first.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline init failed");
    expect(first.prepare(request("op_12345678")).reserved(), "first prepare failed");
    expect(second.prepare(request("op_87654321")).error == devour::client::UpdateAuthorizationStoreError::Conflict, "different SID/op prepare did not conflict");
    expect(second.reserve(request("op_12345678")).reserved(), "second store could not reserve exact durable pending");
    expect(second.reserve(request("op_87654321")).error == devour::client::UpdateAuthorizationStoreError::Conflict, "different SID/op reserve did not conflict");
    expectBalanced(backend, "two-store conflict");
}
void crashWriteFailsClosedWithoutZeroFloor()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline init failed");
    backend.failFloorWrite = true;
    expect(store.prepare(request()).error == devour::client::UpdateAuthorizationStoreError::BackendFailure, "floor write failure not reported");
    backend.failFloorWrite = false;
    expect(store.load().record.authorizedFloor == 1U, "failed floor write changed floor");
    backend.failRecordWrite = true;
    expect(store.prepare(request()).error == devour::client::UpdateAuthorizationStoreError::BackendFailure, "record write failure not reported");
    backend.failRecordWrite = false;
    expect(store.load().error != devour::client::UpdateAuthorizationStoreError::None, "prepared floor crash did not fail closed");
    expectBalanced(backend, "write crash");
}
void readbackFailureUnlocksAndFailsClosed()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline init failed");
    backend.corruptRecordReadbackAfterWrite = true;
    expect(store.prepare(request()).error == devour::client::UpdateAuthorizationStoreError::BackendFailure, "corrupt readback accepted");
    expectBalanced(backend, "readback failure");
}
void missingFloorAndRetainedHistoryFailClosed()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), true) == devour::client::UpdateAuthorizationStoreError::BackendFailure, "retained install history allowed zero-floor reset");
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "trusted empty provisioning failed");
    const auto savedFloor = backend.floor;
    backend.floor.clear();
    expect(store.load().error != devour::client::UpdateAuthorizationStoreError::None, "missing floor with record did not fail closed");
    backend.floor = savedFloor;
    backend.bytes.clear();
    expect(store.load().error != devour::client::UpdateAuthorizationStoreError::None, "missing record with floor did not fail closed");
    expectBalanced(backend, "missing floor/record");
}
void allPublicStorePathsUnlockOnEarlyReturnAndException()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline init failed");
    expect(store.prepare(request()).reserved(), "prepare failed");
    expect(store.markInstalling("wrong_op",123U,456U) != devour::client::UpdateAuthorizationStoreError::None, "mark conflict accepted");
    expect(store.complete({"wrong_op","0.3.47",digest(1),true,true,true,true,true,true}) != devour::client::UpdateAuthorizationStoreError::None, "complete conflict accepted");
    expect(store.recordTrustedClock(1U) == devour::client::UpdateAuthorizationStoreError::FloorRollback, "clock rollback accepted");
    backend.failReadFloor = true;
    expect(store.load().error == devour::client::UpdateAuthorizationStoreError::BackendFailure, "read failure not reported");
    backend.failReadFloor = false;
    backend.throwReadRecord = true;
    bool threw = false;
    try { static_cast<void>(store.load()); } catch (const std::runtime_error&) { threw = true; }
    expect(threw, "read exception did not propagate");
    backend.throwReadRecord = false;
    backend.failLock = true;
    const auto locksBefore = backend.locks;
    const auto unlocksBefore = backend.unlocks;
    expect(store.load().error == devour::client::UpdateAuthorizationStoreError::BackendFailure, "lock failure not reported");
    expect(backend.locks == locksBefore && backend.unlocks == unlocksBefore, "failed lock changed lock state");
    backend.failLock = false;
    expectBalanced(backend, "early return/exception");
}
void trustedClockOnlyMovesForward()
{
    FakeBackend backend;
    devour::client::UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(), false) == devour::client::UpdateAuthorizationStoreError::None, "baseline init failed");
    expect(store.recordTrustedClock(1800000100ULL) == devour::client::UpdateAuthorizationStoreError::None, "trusted clock advance failed");
    expect(store.load().record.lastTrustedUnixSeconds == 1800000100ULL, "trusted clock not persisted");
    expect(store.recordTrustedClock(1800000001ULL) == devour::client::UpdateAuthorizationStoreError::FloorRollback, "trusted clock rollback accepted");
    expectBalanced(backend, "trusted clock");
}
void legacyFloorSealMigration() {
    using namespace devour::client;
    FakeBackend backend;UpdateAuthorizationStore store(backend);
    store.initializeBaselineFromTrustedProvisioning(context(),false);store.prepare(request());store.reserve(request());
    backend.bytes[8]=1;backend.bytes.resize(backend.bytes.size()-16);
    const auto hash=devour::profile::sha256(std::string_view(reinterpret_cast<const char*>(backend.bytes.data()),backend.bytes.size()));
    expect(hash.has_value(),"v1 fixture hash failed");
    std::copy(hash->begin(),hash->end(),backend.floor.end()-32);
    expect(store.load().loaded() && store.load().record.authorizedFloor==2,"v1 sealed history unreadable");
    expect(store.markInstalling("op_12345678",123,456)==UpdateAuthorizationStoreError::None,"v1 migration lost authority");
    expect(backend.bytes[8]==2 && store.load().record.authorizedFloor==2,"migration reset floor or kept obsolete codec");
}
void completionProofAndLaunchFailure() {
    using namespace devour::client;
    FakeBackend backend;UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning(context(),false)==UpdateAuthorizationStoreError::None,"baseline");
    expect(store.prepare(request()).reserved() && store.reserve(request()).reserved(),"reserve");
    expect(store.markLaunchFailed("wrong_op",true,true)==UpdateAuthorizationStoreError::Conflict,"failure accepted another operation");
    expect(store.markLaunchFailed("op_12345678",true,true)==UpdateAuthorizationStoreError::None,"prelaunch refusal latched reserved floor");
    expect(store.load().record.authorizedFloor==2 && store.load().record.pendingPhase==UpdateAuthorizationPhase::FailedRecoverable,"floor lowered");
    expect(store.resumeFailed("op_12345678",false)==UpdateAuthorizationStoreError::Conflict,"unproved retry");
    expect(store.resumeFailed("op_12345678",true)==UpdateAuthorizationStoreError::None,"exact never-resumed retry rejected");
    expect(store.markInstalling("op_12345678",123,456)==UpdateAuthorizationStoreError::None,"launch receipt");
    UpdateInstalledProof proof{"op_12345678","0.3.47",digest(2),true,true,true,true,true,true};
    for(unsigned i=0;i<6;++i){auto bad=proof;switch(i){case 0:bad.registeredProductMatches=false;break;case 1:bad.registeredUpgradeMatches=false;break;case 2:bad.installedPayloadMatches=false;break;case 3:bad.runtimePinsMatch=false;break;case 4:bad.servicesMatch=false;break;case 5:bad.receiptMatches=false;break;}
        expect(store.complete(bad)==UpdateAuthorizationStoreError::Conflict,"exit 0/3010 admitted wrong installed tuple");}
    expect(store.complete(proof)==UpdateAuthorizationStoreError::None,"verified installed tuple not committed");
    expect(store.load().record.completedVersion=="0.3.47" && store.load().record.authorizedFloor==2 && store.load().record.pendingPhase==UpdateAuthorizationPhase::Empty,"completion/floor invalid");
}

void sealedV1InstallingHasExplicitIndeterminateRecovery() {
    using namespace devour::client;
    FakeBackend backend; UpdateAuthorizationStore store(backend);
    store.initializeBaselineFromTrustedProvisioning(context(),false);
    store.prepare(request()); store.reserve(request()); store.markInstalling("op_12345678",123,456);
    backend.bytes[8]=1; backend.bytes.resize(backend.bytes.size()-16);
    const auto hash=devour::profile::sha256(std::string_view(reinterpret_cast<const char*>(backend.bytes.data()),backend.bytes.size()));
    expect(hash.has_value(),"sealed v1 digest failed"); std::copy(hash->begin(),hash->end(),backend.floor.end()-32);
    const auto legacy=store.load();
    expect(legacy.loaded() && legacy.record.pendingPhase==UpdateAuthorizationPhase::Installing && !legacy.record.installerProcessId,"legacy Installing fixture invalid");
    expect(store.markLegacyIndeterminate("op_12345678",false)==UpdateAuthorizationStoreError::Conflict,"unknown Installer idle admitted");
    expect(store.markLegacyIndeterminate("wrong_operation",true)==UpdateAuthorizationStoreError::Conflict,"wrong legacy operation admitted");
    expect(store.markLaunchFailed("op_12345678",true,true)==UpdateAuthorizationStoreError::Conflict,"legacy unknown outcome became blind-retryable");
    expect(store.markLegacyIndeterminate("op_12345678",true)==UpdateAuthorizationStoreError::None,"idle legacy recovery latched");
    const auto recovered=store.load();
    expect(recovered.loaded() && recovered.record.pendingPhase==UpdateAuthorizationPhase::FailedIndeterminate &&
        recovered.record.authorizedFloor==legacy.record.authorizedFloor && recovered.record.pendingManifestBytes==legacy.record.pendingManifestBytes &&
        !recovered.record.installerProcessId && backend.bytes[8]==2,"recovery invented PID/erased evidence/floor");
    expect(store.resumeFailed("op_12345678",true)==UpdateAuthorizationStoreError::Conflict && !store.reserve(request()).reserved(),"legacy recovery enabled blind reinstall");
    UpdateInstalledProof proof{"op_12345678","0.3.47",digest(2),true,true,true,true,true,true};
    auto incomplete=proof; incomplete.runtimePinsMatch=false;
    expect(store.complete(incomplete)==UpdateAuthorizationStoreError::Conflict,"legacy completion accepted incomplete tuple");
    expect(store.complete(proof)==UpdateAuthorizationStoreError::None && store.load().record.authorizedFloor==2,"legacy installed tuple cannot complete or floor dropped");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{{"sealed V1 Installing recovery",sealedV1InstallingHasExplicitIndeterminateRecovery},{"v1 floor seal migration",legacyFloorSealMigration},{"installed tuple and prelaunch receipt",completionProofAndLaunchFailure},{"reserve retry", reservesFloorBeforeInstallAndRetriesExactly},
        {"two-store conflict", twoStoresOnSameBackendConflictForDifferentPendingOperation},
        {"crash write", crashWriteFailsClosedWithoutZeroFloor},
        {"readback failure", readbackFailureUnlocksAndFailsClosed},
        {"missing floor", missingFloorAndRetainedHistoryFailClosed},
        {"unlock paths", allPublicStorePathsUnlockOnEarlyReturnAndException},
        {"trusted clock", trustedClockOnlyMovesForward}};
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& e) { std::cerr << "[FAIL] " << name << ": " << e.what() << '\n'; }
    }
    return passed == tests.size() ? 0 : 1;
}
