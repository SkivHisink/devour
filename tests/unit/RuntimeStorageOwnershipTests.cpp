#include "RuntimeOwnerLeaseTestFixture.h"
#include "RuntimeStateTestFixture.h"
#include "client_runtime/RuntimeOwnedStores.h"
#include "app/ClientAccounts.h"
#include "profile/StorageSupport.h"
#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#endif
#include <QCoreApplication>
#include <QDir>
#include <QSettings>
#include <QTemporaryDir>
#include <array>
#include <condition_variable>
#include <iostream>
#include <thread>

void runRuntimeStorageStopTests();
void runRuntimeStorageAuxiliaryTests();
namespace {
using namespace runtime_test;
using namespace devour;
class EmptyComposition final : public RuntimeComposition {};
std::filesystem::path temporaryRoot(const QTemporaryDir& directory)
{return std::filesystem::path(directory.path().toStdWString()).make_preferred();}
QString accountFixturePattern()
{
#ifdef _WIN32
    // Match the existing account fixtures: checkout TEMP can inherit broad
    // writer ACLs. Only a unique synthetic child is created under this held
    // canonical private parent; installed application stores are never opened.
    const auto parent=agent::resolveWindowsLocalAppDataStorageRoot();
    expect(parent.held!=nullptr,"canonical private account fixture parent unavailable");
    const auto drive=parent.path.root_name().wstring();
    expect(drive.size()==2U && drive[1]==L':' && drive!=L"W:" && drive!=L"w:",
        "local writable private account fixture parent required");
    return QString::fromStdWString((parent.path/"DevourA7-account-XXXXXX").wstring());
#else
    return QDir::tempPath()+"/DevourA7-account-XXXXXX";
#endif
}
RuntimeStorageIdentity identity(const std::filesystem::path& root)
{
    RuntimeStorageIdentity value;
    value.sid=value.processSid="S-1-5-21-100-200-300-1001";
    value.logonId=17U;value.sessionId=1U;value.rootDirectory=root;
    value.held=std::make_shared<int>(1);return value;
}
struct Fixture {
    QTemporaryDir temporary;
    std::shared_ptr<Slot> slot=std::make_shared<Slot>();
    Provider provider{slot};
    RuntimeHostResult host;
    std::shared_ptr<RuntimeStorageOwnership> writer;
    unsigned factories{};
    explicit Fixture(const QString& pattern={})
        :temporary(pattern.isEmpty()?QDir::tempPath()+"/DevourA7-storage-XXXXXX":pattern)
    {
        expect(temporary.isValid(),"task-owned temporary root unavailable");
        host=RuntimeFactoryHost::create(provider,[&](const RuntimeMutationTicket& ticket) {
            ++factories;
            auto admitted=RuntimeStorageOwnership::create(ticket,identity(temporaryRoot(temporary)));
            expect(admitted.error==RuntimeStorageError::None,"owner identity not admitted");
            writer=std::move(admitted.ownership);return std::make_unique<EmptyComposition>();
        });
        expect(host.host && writer,"A7 owner was not composed under actual A3 admission");
    }
};
struct Counter { unsigned calls{}; };
class Credentials final:public client::IDeviceCredentialStore {
public:
    explicit Credentials(Counter& counter):counter_(counter) {}
    client::DeviceCredentialStoreError save(const client::EnrolledDeviceCredentials&) override {++counter_.calls;return client::DeviceCredentialStoreError::None;}
    client::DeviceCredentialLoad load() override {++counter_.calls;return {.error=client::DeviceCredentialStoreError::UnprotectFailure};}
    client::DeviceCredentialClearDecision clearAuthorized(const client::AuthorizedDeviceCredentialClear&) override {++counter_.calls;return client::DeviceCredentialClearDecision::Cleared;}
private:Counter& counter_;
};
class Pending final:public client::IPendingEnrollmentStore {
public:
    explicit Pending(Counter& counter):counter_(counter) {}
    client::PendingEnrollmentStoreError save(const client::PendingEnrollmentCompletion&) override {++counter_.calls;return client::PendingEnrollmentStoreError::None;}
    client::PendingEnrollmentLoad load() override {++counter_.calls;return {.error=client::PendingEnrollmentStoreError::NotFound};}
    client::PendingEnrollmentClearDecision clear() override {++counter_.calls;return client::PendingEnrollmentClearDecision::Cleared;}
    client::PendingEnrollmentResetDecision resetAuthorized(const client::AuthorizedPendingEnrollmentReset&) override {++counter_.calls;return client::PendingEnrollmentResetDecision::Reset;}
private:Counter& counter_;
};
class Pairing final:public client::IPendingPairingStore {
public:
    explicit Pairing(Counter& counter):counter_(counter) {}
    client::PendingPairingStoreError save(const client::PendingPairingRecord&) override {++counter_.calls;return client::PendingPairingStoreError::None;}
    client::PendingPairingLoad load() override {++counter_.calls;return {.error=client::PendingPairingStoreError::NotFound};}
    client::PendingPairingClearDecision clear(std::string_view,std::string_view) override {++counter_.calls;return client::PendingPairingClearDecision::Cleared;}
private:Counter& counter_;
};
class Journal final:public client::IClientControlOperationJournal {
public:
    explicit Journal(Counter& counter):counter_(counter) {}
    client::ClientControlOperationJournalError replaceForContinuation(const client::ClientControlOperationRecord&,const client::ClientControlOperationRecord&) override {++counter_.calls;return client::ClientControlOperationJournalError::None;}
    client::ClientControlOperationJournalError prepare(const client::ClientControlOperationRecord&) override {++counter_.calls;return client::ClientControlOperationJournalError::None;}
    client::ClientControlOperationJournalError markRefreshApplied(std::string_view,const client::SessionTokens&) override {++counter_.calls;return client::ClientControlOperationJournalError::None;}
    client::ClientControlOperationJournalError markMutationApplied(std::string_view,std::string_view) override {++counter_.calls;return client::ClientControlOperationJournalError::None;}
    client::ClientControlOperationLoad load() override {++counter_.calls;return {.error=client::ClientControlOperationJournalError::NotFound};}
    client::ClientControlOperationJournalError clear(std::string_view) override {++counter_.calls;return client::ClientControlOperationJournalError::None;}
    client::ClientControlOperationResetDecision resetAuthorized(const client::AuthorizedClientControlOperationReset&) override {++counter_.calls;return client::ClientControlOperationResetDecision::Reset;}
private:Counter& counter_;
};
class Schedule final:public client::ICatalogRefreshStateStore {
public:
    explicit Schedule(Counter& counter):counter_(counter) {}
    client::CatalogRefreshStateLoad load() override {++counter_.calls;return {.error=client::CatalogRefreshStateStoreError::NotFound};}
    client::CatalogRefreshStateStoreError save(const client::CatalogRefreshState&) override {++counter_.calls;return client::CatalogRefreshStateStoreError::None;}
private:Counter& counter_;
};
class Versions final:public profile::IManifestVersionStore,public profile::IManifestVersionReset {
public:
    explicit Versions(Counter& counter):counter_(counter) {}
    profile::VersionRecordPresence recordPresence(std::string_view) override {++counter_.calls;return profile::VersionRecordPresence::Present;}
    profile::VersionDecision checkExisting(std::string_view,std::uint64_t,std::span<const std::uint8_t,32>) override {++counter_.calls;return profile::VersionDecision::Idempotent;}
    profile::VersionDecision checkAndAdvance(std::string_view,std::uint64_t,std::span<const std::uint8_t,32>) override {++counter_.calls;return profile::VersionDecision::Advanced;}
    profile::VersionDecision checkAndAdvanceEpoch(std::string_view,std::uint64_t,std::uint64_t,std::span<const std::uint8_t,32>) override {++counter_.calls;return profile::VersionDecision::Advanced;}
    profile::VersionResetDecision resetAuthorized(const profile::AuthorizedManifestVersionReset&) override {++counter_.calls;return profile::VersionResetDecision::Reset;}
private:Counter& counter_;
};
class Failover final:public failover::IFailoverStateStore {
public:
    explicit Failover(Counter& counter):counter_(counter) {}
    failover::FailoverStateLoadResult load(const failover::FailoverStateContext&) override {++counter_.calls;return {.status=failover::FailoverStateLoadStatus::NotFound};}
    failover::FailoverStateSaveResult save(const failover::FailoverStateContext&,std::uint64_t,const failover::PersistedFailoverState&) override {++counter_.calls;return {.status=failover::FailoverStateSaveStatus::Saved};}
private:Counter& counter_;
};
class DiagnosticStorage final:public app::IDiagnosticsPendingStorage {
public:
    explicit DiagnosticStorage(Counter& counter):counter_(counter) {}
    app::DiagnosticsPendingStoreError lock() override {++counter_.calls;return app::DiagnosticsPendingStoreError::None;}
    void unlock() noexcept override {}
    app::DiagnosticsProtectedRead read(std::size_t) override {++counter_.calls;return {.error=app::DiagnosticsPendingStoreError::NotFound};}
    bool storeAtomically(std::span<const std::uint8_t>) override {++counter_.calls;return true;}
    bool remove() override {++counter_.calls;return true;}
private:Counter& counter_;
};
class ControllerLease final:public failover::IFailoverControllerLease {
public:
    explicit ControllerLease(Counter& counter):counter_(counter) {}
    failover::FailoverControllerLeaseStatus tryAcquire() noexcept override {++counter_.calls;return failover::FailoverControllerLeaseStatus::Acquired;}
    failover::FailoverControllerLeaseStatus status() const noexcept override {++counter_.calls;return failover::FailoverControllerLeaseStatus::Acquired;}
private:Counter& counter_;
};
class ContendedSchedule final:public client::ICatalogRefreshStateStore {
public:
    client::CatalogRefreshStateLoad load() override{return {.error=client::CatalogRefreshStateStoreError::NotFound};}
    client::CatalogRefreshStateStoreError save(const client::CatalogRefreshState&) override
    {
        ++attempts;
        if(profile::storage::nonblockingStorageLocksRequired())return client::CatalogRefreshStateStoreError::LockFailure;
        ++wouldWait;return client::CatalogRefreshStateStoreError::WriteFailure;
    }
    unsigned attempts{},wouldWait{},writes{};
};
void nonblockingAndIndependentStop()
{
    expect(!profile::storage::nonblockingStorageLocksRequired(),"legacy locking policy was changed outside owner storage");
    Fixture fixture;
    bool threw=false;
    try {
        (void)fixture.writer->runMutation(RuntimeStorageFamily::Schedule,[&] {
            expect(profile::storage::nonblockingStorageLocksRequired(),"owner storage did not refuse sidecar contention");
            expect(fixture.writer->runMutation(RuntimeStorageFamily::Floors,[&] {
                expect(profile::storage::nonblockingStorageLocksRequired(),"nested owner scope dropped locking policy");
            }),"nested owner storage was refused");
            expect(profile::storage::nonblockingStorageLocksRequired(),"nested scope restored the legacy policy too early");
            std::atomic<bool> otherThreadPolicy{true};
            std::jthread other([&]{otherThreadPolicy=profile::storage::nonblockingStorageLocksRequired();});other.join();
            expect(!otherThreadPolicy,"owner-only locking policy leaked to another thread");
            throw std::runtime_error("synthetic_storage_failure");
        });
    } catch(const std::runtime_error& error) {threw=std::string(error.what())=="synthetic_storage_failure";}
    expect(threw && !profile::storage::nonblockingStorageLocksRequired(),"exception leaked owner nonblocking policy into legacy GUI work");
    auto concrete=std::make_unique<ContendedSchedule>();auto* observed=concrete.get();
    auto schedule=runtimeOwnedScheduleStore(fixture.writer,std::move(concrete));
    auto memory=std::make_shared<runtime_state_test::MemoryRuntimeStorage>();
    auto storage=runtimeOwnedStateStore(fixture.writer,memory);
    auto transaction=std::make_shared<RuntimeStateTransaction>(storage);
    OperationAdmission admission(transaction);
    const auto start=admission.explicitStart(fixture.host.host->ticket(),runtime_state_test::request("a7-before-lock"));
    expect(start.accepted(),"synthetic Start not committed before held-lock test");
    expect(schedule->save({})==client::CatalogRefreshStateStoreError::LockFailure && observed->attempts==1U &&
        observed->wouldWait==0U && observed->writes==0U,"held sidecar was waited on or mutated under owner ticket");
    const auto stop=admission.revoke(fixture.host.host->ticket(),
        runtime_state_test::stopRequest("a7-stop-after-lock",start.state.revision),RuntimeOperationKind::Stop);
    expect(stop.accepted() && !stop.state.desired.connected,"auxiliary held-lock refusal blocked independent owner Stop");
    expect(!profile::storage::nonblockingStorageLocksRequired(),"owner policy survived completed Stop");
}
void concreteStores()
{
    Fixture fixture;Counter counter;
    auto credentials=runtimeOwnedCredentialStore(fixture.writer,std::make_unique<Credentials>(counter));
    auto pending=runtimeOwnedPendingEnrollmentStore(fixture.writer,std::make_unique<Pending>(counter));
    auto pairing=runtimeOwnedPendingPairingStore(fixture.writer,std::make_unique<Pairing>(counter));
    auto journal=runtimeOwnedControlJournal(fixture.writer,std::make_unique<Journal>(counter));
    auto schedule=runtimeOwnedScheduleStore(fixture.writer,std::make_unique<Schedule>(counter));
    auto nativeVersions=std::make_shared<Versions>(counter);
    auto versions=runtimeOwnedVersionStore(fixture.writer,nativeVersions,nativeVersions);
    auto failoverStore=runtimeOwnedFailoverStore(fixture.writer,std::make_unique<Failover>(counter));
    auto lease=runtimeOwnedFailoverLease(fixture.writer,std::make_unique<ControllerLease>(counter));
    auto diagnostic=runtimeOwnedDiagnosticStorage(fixture.writer,std::make_shared<DiagnosticStorage>(counter));
    std::array<std::uint8_t,32> digest{};
    const auto exercise=[&] {
        (void)credentials->save({});(void)credentials->load();(void)credentials->clearAuthorized({});
        (void)pending->save({});(void)pending->load();(void)pending->clear();(void)pending->resetAuthorized({});
        (void)pairing->save({});(void)pairing->load();(void)pairing->clear("claim","complete");
        (void)journal->prepare({});(void)journal->replaceForContinuation({},{});
        (void)journal->markRefreshApplied("id",{});(void)journal->markMutationApplied("id","op");
        (void)journal->load();(void)journal->clear("id");(void)journal->resetAuthorized({});
        (void)schedule->save({});(void)schedule->load();
        (void)versions.store->recordPresence("id");(void)versions.store->checkExisting("id",1U,digest);
        (void)versions.store->checkAndAdvance("id",1U,digest);(void)versions.store->checkAndAdvanceEpoch("id",1U,1U,digest);
        (void)versions.reset->resetAuthorized({});
        (void)failoverStore->load({});(void)failoverStore->save({},0U,{});
        (void)lease->tryAcquire();(void)lease->status();
        (void)diagnostic->lock();(void)diagnostic->read(1024U);(void)diagnostic->storeAtomically({});(void)diagnostic->remove();
        diagnostic->unlock();
    };
    exercise();expect(counter.calls==32U,"concrete store wrapper omitted or duplicated an interface operation");
    expect(credentials->load().error==client::DeviceCredentialStoreError::UnprotectFailure &&
        fixture.writer->lastError()==RuntimeStorageError::ProfileUnavailable,"DPAPI refusal was hidden by a fallback");
    const auto before=counter.calls;
    fixture.writer->freezeForMaintenance();exercise();
    expect(counter.calls==before,"frozen concrete credential/pending/schedule/floor/diagnostic store was entered");
    expect(fixture.writer->lastError()==RuntimeStorageError::MaintenanceFrozen,"maintenance refusal lost its type");
    auto memory=std::make_shared<runtime_state_test::MemoryRuntimeStorage>();
    auto state=runtimeOwnedStateStore(fixture.writer,memory);
    const auto blob=encodeRuntimeState({});
    expect(!blob.empty() && state->compareExchange({},blob)==RuntimeStateError::None && memory->writes==1U,
        "maintenance freeze blocked exact A4 state/Stop persistence");
    fixture.host.host.reset();
    expect(state->compareExchange(blob,blob)==RuntimeStateError::AdmissionDenied && memory->writes==1U,
        "state wrapper retained write authority after owner teardown");
}
void accountAndLateCallback()
{
    Fixture fixture(accountFixturePattern());
    app::ClientAccounts accounts(temporaryRoot(fixture.temporary),fixture.writer->admission(RuntimeStorageFamily::Account));
    const auto id=accounts.create();
    if(id.empty())throw std::runtime_error("guarded account create refused: "+accounts.storageError());
    if(!accounts.setActive(id))throw std::runtime_error("guarded account selection refused: "+accounts.storageError());
    if(!accounts.describe({.title="Synthetic A7"}))throw std::runtime_error("guarded account description refused: "+accounts.storageError());
    const auto bytes=profile::storage::readFileBounded(std::filesystem::path(temporaryRoot(fixture.temporary))/"accounts.json",65536U);
    expect(bytes.loaded(),"task-owned account index not persisted");
    Counter counter;
    auto schedule=runtimeOwnedScheduleStore(fixture.writer,std::make_unique<Schedule>(counter));
    std::mutex mutex;std::condition_variable condition;bool ready=false,release=false;bool admitted=true;
    std::jthread worker([&] {
        {std::unique_lock lock(mutex);ready=true;condition.notify_all();condition.wait(lock,[&]{return release;});}
        admitted=schedule->save({})==client::CatalogRefreshStateStoreError::None;
    });
    {std::unique_lock lock(mutex);condition.wait(lock,[&]{return ready;});}
    fixture.writer->freezeForMaintenance();
    {const std::lock_guard lock(mutex);release=true;}condition.notify_all();worker.join();
    expect(!admitted && counter.calls==0U,"late captured schedule callback bypassed maintenance freeze");
    expect(accounts.create().empty() && !accounts.describe({.title="late"}) && !accounts.setActive("") &&
        !accounts.remove("anything") && !accounts.resetLocalIndex(),"account mutation survived owner freeze");
    const auto after=profile::storage::readFileBounded(std::filesystem::path(temporaryRoot(fixture.temporary))/"accounts.json",65536U);
    expect(after.bytes==bytes.bytes,"denied account callback changed persisted user metadata");
    fixture.host.host.reset();
    expect(!fixture.writer->runMutation(RuntimeStorageFamily::RuntimeState,[]{}),"destroyed owner kept a writer");
}
void storageSingleWriter()
{
    Fixture fixture;
    unsigned lostFactories{};Provider contender(fixture.slot);
    const auto lost=RuntimeFactoryHost::create(contender,[&](const auto&) {
        ++lostFactories;return std::make_unique<EmptyComposition>();
    });
    expect(!lost.host && lost.status==RuntimeOwnerStatus::OwnerConflict && lostFactories==0U && fixture.factories==1U,
        "second principal owner constructed storage before A3 admission");
    const std::array families{RuntimeStorageFamily::Stage,RuntimeStorageFamily::Credential,RuntimeStorageFamily::Pending,
        RuntimeStorageFamily::Schedule,RuntimeStorageFamily::Floors,RuntimeStorageFamily::KeyPool,RuntimeStorageFamily::Room,
        RuntimeStorageFamily::Diagnostic,RuntimeStorageFamily::Account,RuntimeStorageFamily::Failover};
    unsigned effects{};
    for(const auto family:families)expect(fixture.writer->runMutation(family,[&]{++effects;}),"current owner family refused");
    expect(effects==families.size(),"storage family guard duplicated writes");
    const auto captured=fixture.writer->admission(RuntimeStorageFamily::Credential);
    fixture.host.host->revoke();
    expect(!captured([&]{++effects;}) && effects==families.size(),"revoked captured ticket refreshed itself for a late write");
    concreteStores();accountAndLateCallback();nonblockingAndIndependentStop();runRuntimeStorageAuxiliaryTests();runRuntimeStorageStopTests();
}
void identityContract()
{
    Fixture fixture;
    auto value=identity(temporaryRoot(fixture.temporary));
    value.evidence=RuntimeStorageEvidence::NativeCurrentUser;
    auto allowed=RuntimeStorageOwnership::create(fixture.host.host->ticket(),value);
    expect(allowed.error==RuntimeStorageError::None && allowed.ownership &&
        allowed.ownership->identity().evidence==RuntimeStorageEvidence::ContractOnly,
        "supplied identity promoted itself to native DPAPI proof");
    value.processSid="S-1-5-21-100-200-300-1002";
    expect(RuntimeStorageOwnership::create(fixture.host.host->ticket(),value).error==RuntimeStorageError::IdentityMismatch,
        "cross-user DPAPI composition was admitted");
    value=identity(temporaryRoot(fixture.temporary));value.runtimeOwner=false;
    expect(RuntimeStorageOwnership::create(fixture.host.host->ticket(),value).error==RuntimeStorageError::OwnerRequired,"frontend created writable stores");
    for(const auto pair:std::array{std::pair{RuntimeProfileState::Locked,RuntimeStorageError::ProfileLocked},
        std::pair{RuntimeProfileState::Unloaded,RuntimeStorageError::ProfileUnloaded},
        std::pair{RuntimeProfileState::Unavailable,RuntimeStorageError::ProfileUnavailable}}) {
        value=identity(temporaryRoot(fixture.temporary));value.profile=pair.first;
        expect(RuntimeStorageOwnership::create(fixture.host.host->ticket(),value).error==pair.second,"locked/unloaded profile lost typed refusal");
    }
    for(const auto& root:std::array<std::filesystem::path,3>{"relative",L"W:\\forbidden",temporaryRoot(fixture.temporary)/".."/"escape"}) {
        value=identity(root);
        expect(RuntimeStorageOwnership::create(fixture.host.host->ticket(),value).error==RuntimeStorageError::InvalidRoot,"root migration/escape was admitted");
    }
    RuntimeProfileState profileState=RuntimeProfileState::LoadedUnlocked;
    auto live=RuntimeStorageOwnership::create(fixture.host.host->ticket(),identity(temporaryRoot(fixture.temporary)),[&]{return profileState;});
    expect(live.ownership!=nullptr,"injected profile contract unavailable");
    unsigned writes{};expect(live.ownership->runMutation(RuntimeStorageFamily::Credential,[&]{++writes;}),"loaded-profile write refused");
    profileState=RuntimeProfileState::Unloaded;
    expect(!live.ownership->runMutation(RuntimeStorageFamily::Credential,[&]{++writes;}) && writes==1U &&
        live.ownership->lastError()==RuntimeStorageError::ProfileUnloaded,"profile unload after construction wrote a credential");
    profileState=RuntimeProfileState::Locked;
    expect(!live.ownership->runMutation(RuntimeStorageFamily::Credential,[&]{++writes;}) && writes==1U &&
        std::string(runtimeStorageErrorCode(live.ownership->lastError()))=="dpapi_profile_locked","profile lock was not a typed refusal");
    profileState=RuntimeProfileState::LoadedUnlocked;
    expect(live.ownership->runMutation(RuntimeStorageFamily::Credential,[&]{++writes;}) && writes==2U,
        "profile recovery silently selected an alternative store");
}
}
int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);QTemporaryDir settings;
    if(!settings.isValid()){std::cerr<<"task-owned settings root unavailable\n";return 1;}
    QCoreApplication::setOrganizationName("DevourA7Fixture");QCoreApplication::setApplicationName("StorageOwner");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settings.path());
    QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,settings.path());
    try {
        if(argc!=2)throw std::runtime_error("exact A7 selector required");
        const std::string selector=argv[1];
        if(selector=="storage-single-writer")storageSingleWriter();
        else if(selector=="dpapi-identity-contract")identityContract();
        else throw std::runtime_error("unknown A7 selector");
        std::cout<<"PASS "<<selector<<'\n';return 0;
    } catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
