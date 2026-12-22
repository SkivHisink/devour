#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "app/ClientAccounts.h"
#include "profile/ClientStoragePaths.h"
#include "profile/StorageSupport.h"
#include "profile/WindowsDpapiManifestVersionStore.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"
#include "client/WindowsDpapiPendingPairingStore.h"
#include "client/WindowsDpapiCatalogRefreshStateStore.h"
#include "failover/WindowsDpapiFailoverStateStore.h"
#include "failover/windows/WindowsFailoverControllerLease.h"
#include "client/PairingContract.h"
#include "../helpers/WindowsTestJunction.h"
#include <QCoreApplication>
#include <QStandardPaths>
#include <array>
#include <algorithm>
#include <cwctype>
#include <iostream>
#include <stdexcept>
#include <filesystem>
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>
using namespace devour;
namespace {
void require(bool value,const char* why){if(!value)throw std::runtime_error(why);}
std::filesystem::path known(REFKNOWNFOLDERID id){PWSTR p{};require(SUCCEEDED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&p)),"known folder lookup");std::filesystem::path result(p);CoTaskMemFree(p);return result;}

void createPrivateStorageFixture(const std::filesystem::path& directory)
{
    // Model a private LocalAppData directory regardless of the build volume's
    // ACL. ClientAccounts must still refuse writes through a shared lock file.
    const auto sid = agent::currentProcessUserSid();
    require(sid.has_value(), "scratch fixture owner SID unavailable");
    const auto sddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + *sid + L")";
    PSECURITY_DESCRIPTOR descriptor{};
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
        &descriptor, nullptr) != FALSE, "scratch fixture ACL creation failed");
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const BOOL created = CreateDirectoryW(directory.c_str(), &security);
    LocalFree(descriptor);
    require(created != FALSE, "private scratch fixture directory was not created");
}

void stores(const std::filesystem::path& root){
    require(agent::admitWindowsStateStoragePath(root).route==agent::WindowsStateStorageRoute::CurrentUser,"actual user store was not current-user");
    const std::array<std::uint8_t,3> one{1,2,3},two{4,5,6};
    const auto atomicPath=root/"atomic-repeat.bin";
    require(profile::storage::atomicWriteFile(atomicPath,one)==profile::storage::AtomicWriteError::None,"first user atomic write failed");
    const auto replacement=profile::storage::atomicWriteFile(atomicPath,two);
    if(replacement!=profile::storage::AtomicWriteError::None)throw std::runtime_error("repeat user atomic failed code="+std::to_string(static_cast<int>(replacement))+" native="+std::to_string(GetLastError())+" route="+std::to_string(static_cast<int>(agent::admitWindowsStateStoragePath(atomicPath).route))+" routeReason="+std::to_string(agent::admitWindowsStateStoragePath(atomicPath).refusalReason));
    const auto replaced=profile::storage::readFileBounded(atomicPath,3);
    require(replaced.loaded()&&replaced.bytes.size()==two.size()&&std::equal(two.begin(),two.end(),replaced.bytes.begin()),"repeat user atomic did not publish new bytes");
    auto identity=client::generateDeviceIdentity();require(identity.generated(),"synthetic identity");
    constexpr std::string_view code="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCD";
    auto bytes=std::span(reinterpret_cast<const std::uint8_t*>(code.data()),code.size());
    const auto claim=client::pairingClaimBody(bytes,*identity.identity,"windows","0.3.49");require(claim.has_value(),"synthetic claim");
    client::PendingPairingRecord pending{.identity=std::move(*identity.identity),.code=profile::SecretBytes(std::vector<std::uint8_t>(bytes.begin(),bytes.end())),
        .claimBody=claim->canonicalJson,.claimBodySha256=claim->sha256,.claimIdempotencyKey="77777777-7777-4777-8777-777777777777",
        .completionIdempotencyKey="88888888-8888-4888-8888-888888888888",.retryUntilUnixSeconds=1791504600};
    client::WindowsDpapiPendingPairingStore pairing(root/"pairing-pending");
    require(pairing.save(pending)==client::PendingPairingStoreError::None&&pairing.load().loaded(),"production pending pairing save/load refused Qt layout");
    require(pairing.save(pending)==client::PendingPairingStoreError::None,"existing pending pairing replacement refused");
    auto credentialIdentity=client::generateDeviceIdentity();require(credentialIdentity.generated(),"credential identity");
    client::EnrolledDeviceCredentials credentials{.identity=std::move(*credentialIdentity.identity),.deviceId="22222222-2222-4222-8222-222222222222",
        .profileId="11111111-1111-4111-8111-111111111111",.refreshFamilyId="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .refreshCredential=profile::SecretBytes(std::vector<std::uint8_t>(64,42))};
    client::WindowsDpapiDeviceCredentialStore credentialStore(root/"credentials");
    require(credentialStore.save(credentials)==client::DeviceCredentialStoreError::None&&credentialStore.load().loaded(),"production credentials refused Qt layout");
    require(credentialStore.save(credentials)==client::DeviceCredentialStoreError::None,"existing credential replacement refused");
    for(const auto* name:{"versions","catalog-versions","policy-versions"}){
        profile::WindowsDpapiManifestVersionStore floor(root/name);std::array<std::uint8_t,32> digest{};digest[0]=42;
        require(floor.checkAndAdvanceEpoch(credentials.profileId,42,7,digest)==profile::VersionDecision::Advanced,"production floor save refused Qt layout");
        profile::WindowsDpapiManifestVersionStore reopened(root/name);
        require(reopened.checkAndAdvanceEpoch(credentials.profileId,41,7,digest)==profile::VersionDecision::Rollback&&
            reopened.checkAndAdvanceEpoch(credentials.profileId,42,7,digest)==profile::VersionDecision::Idempotent,"Qt floor restart lost rollback state");
        require(reopened.checkAndAdvanceEpoch(credentials.profileId,43,7,digest)==profile::VersionDecision::Advanced,"existing Qt floor replacement refused");
    }
    const auto scheduleRoot = root / "catalog-schedule";
    client::WindowsDpapiCatalogRefreshStateStore schedule(scheduleRoot, credentials.profileId);
    require(schedule.save({1791504600000LL, 3}) == client::CatalogRefreshStateStoreError::None,
        "production catalog schedule save refused Qt layout");
    client::WindowsDpapiCatalogRefreshStateStore reopenedSchedule(scheduleRoot, credentials.profileId);
    const auto scheduled = reopenedSchedule.load();
    require(scheduled.loaded() && scheduled.state.nextAttemptUnixMilliseconds == 1791504600000LL && scheduled.state.retryAttempt == 3,
        "catalog schedule did not survive restart");
    require(reopenedSchedule.save({1791504600001LL, 4}) == client::CatalogRefreshStateStoreError::None,"existing catalog schedule replacement refused");
    failover::WindowsFailoverControllerLease lease(root / "failover");
    require(lease.status() == failover::FailoverControllerLeaseStatus::Acquired, "production user lease refused Qt layout");
    failover::WindowsDpapiFailoverStateStore failoverStore(root / "failover");
    const failover::FailoverStateContext context{credentials.profileId, credentials.deviceId, 42, std::string(64, 'a')};
    const failover::PersistedFailoverState state{{std::string(64, 'a'), 1000000}, {{"candidate-primary", 300}}, {0, 60}, "candidate-backup"};
    require(failoverStore.save(context, 0, state).status == failover::FailoverStateSaveStatus::Saved &&
        failoverStore.load(context).status == failover::FailoverStateLoadStatus::Loaded, "production failover state refused Qt layout");
    require(failoverStore.save(context, 1, state).status == failover::FailoverStateSaveStatus::Saved,"existing failover revision replacement refused");
    app::ClientAccounts accounts(root);
    const auto account=accounts.create();
    require(!account.empty(), "production account creation refused the private Qt layout");
    require(accounts.setActive(account), "production account switch refused the private Qt layout");
    require(accounts.describe({.title="SYNTHETIC ACCOUNT"}), "production account description was not saved");
    app::ClientAccounts reopenedAccounts(root);
    require(reopenedAccounts.activeId()==account&&reopenedAccounts.list().back().title=="SYNTHETIC ACCOUNT","account save/restart failed");
    require(reopenedAccounts.setActive("")&&reopenedAccounts.remove(account),"account delete with held parent failed");
    app::ClientAccounts afterRemove(root);require(afterRemove.size()==1&&!std::filesystem::exists(root/"accounts"/account),"account removal was not persisted");
}
}
int main(int argc,char** argv){
    SetErrorMode(GetErrorMode()|SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    QCoreApplication application(argc,argv);
    QCoreApplication::setOrganizationName(QString::fromLatin1(profile::storage::ClientOrganization.data()));
    QCoreApplication::setApplicationName(QString::fromLatin1(profile::storage::ClientApplication.data()));
    try{
        const auto qtRoot=profile::storage::clientRootFromAppLocalData(std::filesystem::path(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation).toStdWString()));
        require(qtRoot==known(FOLDERID_LocalAppData)/profile::storage::ClientOrganization/profile::storage::ClientApplication/"client","test no longer derives production Qt root");
        const auto local=agent::resolveWindowsLocalAppDataStorageRoot();
        require(local.held!=nullptr,"native LocalAppData canonical root refused");
        const auto actual=profile::storage::clientRootFromAppLocalData(local.path/profile::storage::ClientOrganization/profile::storage::ClientApplication);
        const auto observed=agent::admitWindowsStateStoragePath(actual);
        if(observed.route!=agent::WindowsStateStorageRoute::CurrentUser)throw std::runtime_error("real AppLocalDataLocation route regression, metadata reason="+std::to_string(observed.refusalReason));
        auto actualCase=actual.wstring();std::transform(actualCase.begin(),actualCase.end(),actualCase.begin(),::towupper);
        require(agent::admitWindowsStateStoragePath(actualCase).route==agent::WindowsStateStorageRoute::CurrentUser,"case spelling changed verified user authority");
        const auto programData=known(FOLDERID_ProgramData);
        for(const auto& p:{programData/L"DevourAgent",programData/L"Devour",programData/L"devouraGeNt"})
            require(agent::admitWindowsStateStoragePath(p).route==agent::WindowsStateStorageRoute::Machine,"machine/legacy/case got user fallback");
        for(const auto& p:{actual/L".."/L"other",std::filesystem::path(L"\\\\?\\C:\\ProgramData\\DevourAgent"),std::filesystem::path(L"C:\\PROGRA~3\\DevourAgent")})
            require(agent::admitWindowsStateStoragePath(p).route==agent::WindowsStateStorageRoute::Refused,"device/dot/short alias admitted");
        const auto tempRoot=agent::resolveWindowsKnownFolderStorageRoot(std::filesystem::temp_directory_path().lexically_normal());
        require(tempRoot.held!=nullptr,"native temporary canonical root refused");
        const auto temporary=tempRoot.path/std::filesystem::path(L"r9-user-route-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
        createPrivateStorageFixture(temporary);
        struct Cleanup{std::filesystem::path p;~Cleanup(){std::error_code ec;std::filesystem::remove_all(p,ec);}} cleanup{temporary};
        const auto root=profile::storage::clientRootFromAppLocalData(temporary/profile::storage::ClientOrganization/profile::storage::ClientApplication);
        stores(root);
        const auto reparse=temporary/L"alias";
        // Junction fixture uses a production route only. Target is synthetic,
        // never an installed product. No privileged caller or native engine.
        const auto target=temporary/L"target";std::filesystem::create_directory(target);
        require(tests::createWindowsTestDirectoryJunction(temporary,reparse,target),"junction fixture creation failed");
        struct Unlink{std::filesystem::path p;~Unlink(){std::error_code ec;std::filesystem::remove(p,ec);}} unlinkUser{reparse};
        require(agent::admitWindowsStateStoragePath(reparse/L"Devour"/L"Devour"/L"client").route==agent::WindowsStateStorageRoute::Refused,"junction alias admitted user IO");
        app::ClientAccounts aliasedAccounts(reparse/L"Devour"/L"Devour"/L"client");
        require(aliasedAccounts.size()==0&&aliasedAccounts.create().empty()&&!aliasedAccounts.setActive("")&&std::filesystem::is_empty(target),
            "account root alias followed before load/create/save");
        client::WindowsDpapiDeviceCredentialStore aliased(reparse/L"credentials");
        require(aliased.load().error==client::DeviceCredentialStoreError::StorageFailure&&std::filesystem::is_empty(target),"alias entry point created a lock or followed target");
        client::WindowsDpapiCatalogRefreshStateStore aliasedSchedule(reparse / L"catalog-schedule", "11111111-1111-4111-8111-111111111111");
        require(aliasedSchedule.load().error == client::CatalogRefreshStateStoreError::LockFailure &&
            std::filesystem::is_empty(target), "catalog schedule followed alias before admission");
        failover::WindowsDpapiFailoverStateStore aliasedFailover(reparse / L"failover");
        const failover::FailoverStateContext context{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", 42, std::string(64, 'a')};
        require(aliasedFailover.load(context).status == failover::FailoverStateLoadStatus::Failure && std::filesystem::is_empty(target),
            "failover store followed alias before admission");
        failover::WindowsFailoverControllerLease aliasedLease(reparse / L"failover");
        require(aliasedLease.status() == failover::FailoverControllerLeaseStatus::Failure && std::filesystem::is_empty(target),
            "failover lease followed alias before admission");
        std::filesystem::remove(reparse);
        const auto accountsRoot=root/"accounts";
        app::ClientAccounts liveAccounts(root);
        const auto victim=liveAccounts.create();require(!victim.empty(),"account alias-remove setup failed");
        const auto listBefore=profile::storage::readFileBounded(root/"accounts.json",65536);
        const auto victimDirectory=accountsRoot/victim;
        std::filesystem::remove(victimDirectory);
        require(tests::createWindowsTestDirectoryJunction(temporary,victimDirectory,target),"account slot junction fixture failed");
        Unlink unlinkVictim{victimDirectory};
        require(!liveAccounts.remove(victim)&&std::filesystem::is_empty(target)&&
            profile::storage::readFileBounded(root/"accounts.json",65536).bytes==listBefore.bytes,"account remove followed alias or changed list");
        app::ClientAccounts ignoredAlias(root);
        require(ignoredAlias.size()==0&&!ignoredAlias.indexReadable()&&ignoredAlias.storageError()=="account_index_invalid"&&
            std::filesystem::is_empty(target)&&profile::storage::readFileBounded(root/"accounts.json",65536).bytes==listBefore.bytes,
            "account alias index was not preserved as unreadable recovery state");
        std::filesystem::remove(victimDirectory);
        std::filesystem::remove(accountsRoot);
        require(tests::createWindowsTestDirectoryJunction(temporary,accountsRoot,target),"accounts child junction fixture failed");
        Unlink unlinkAccounts{accountsRoot};
        app::ClientAccounts badChild(root);
        require(badChild.create().empty()&&std::filesystem::is_empty(target),"account child alias followed before create");
        std::filesystem::remove(accountsRoot);
        const auto machineAlias=temporary/L"machine-alias";
        require(tests::createWindowsTestDirectoryJunction(temporary,machineAlias,programData/L"DevourAgent"),"machine junction fixture creation failed");
        Unlink unlinkMachine{machineAlias};
        require(agent::admitWindowsStateStoragePath(machineAlias/L"synthetic-never-opened").route==agent::WindowsStateStorageRoute::Refused,
            "machine namespace junction received user fallback");
        std::filesystem::remove(machineAlias);
        std::wstring shortRoot(32768,L'\0');
        const auto count=GetShortPathNameW(root.c_str(),shortRoot.data(),static_cast<DWORD>(shortRoot.size()));
        require(count>0&&count<shortRoot.size(),"short-name metadata lookup failed");shortRoot.resize(count);
        if(_wcsicmp(shortRoot.c_str(),root.c_str())!=0)
            require(agent::admitWindowsStateStoragePath(shortRoot).route==agent::WindowsStateStorageRoute::Refused,"actual user short-name alias admitted");
        else std::cout<<"8.3 alias not exposed by this volume; explicit short spelling negative executed\n";
        std::cout<<"Native production Qt route read-only + exact Qt layout production pairing/credentials/floors/catalog schedule/failover PASS; aliases refuse before store creation\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
