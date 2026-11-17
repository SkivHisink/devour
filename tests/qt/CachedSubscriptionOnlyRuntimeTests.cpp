#include "app/CachedSubscriptionOnlyRuntime.h"
#include "app/ClientSubscriptionController.h"
#include "client/ClientSubscription.h"
#include "profile/ManifestVersionAtomicStore.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Json=nlohmann::json;
using namespace devour::app;
using namespace devour::client;
using namespace devour::profile;
using namespace std::chrono_literals;
constexpr std::string_view Device="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view Profile="cccccccc-cccc-4ccc-8ccc-cccccccccccc";
constexpr std::string_view OtherDevice="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view KeyId="rfc8032-w1-c4-c5-test";
// Published RFC8032 section7.1 TEST1 public vector, not a production key.
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
void expect(const bool condition,const std::string& message)
{if(!condition)throw std::runtime_error(message);}
void waitUntil(const std::function<bool()>& predicate,const std::string& message)
{
    if(predicate())return;
    QEventLoop loop;
    QTimer poll,deadline;
    deadline.setSingleShot(true);poll.setInterval(1);
    QObject::connect(&deadline,&QTimer::timeout,&loop,&QEventLoop::quit);
    QObject::connect(&poll,&QTimer::timeout,&loop,[&]{if(predicate())loop.quit();});
    deadline.start(3000);poll.start();
    loop.exec(QEventLoop::ExcludeUserInputEvents);
    expect(deadline.isActive() && predicate(),message);
}
Json fixture()
{
#ifdef DEVOUR_W1_FIXTURE_DIR
    const auto path=std::filesystem::path(DEVOUR_W1_FIXTURE_DIR)/"subscription-golden.json";
#else
    const auto path=std::filesystem::path(__FILE__).parent_path().parent_path()/"fixtures"/"w1"/"subscription-golden.json";
#endif
    std::ifstream input(path,std::ios::binary);expect(input.good(),"missing public subscription fixture");return Json::parse(input);
}
std::filesystem::path temporaryPath(const QTemporaryDir& directory)
{
    expect(directory.isValid(),"fixture directory unavailable");
#ifdef _WIN32
    const auto path=std::filesystem::path(directory.path().toStdWString()).make_preferred();
#else
    const auto path=std::filesystem::path(directory.path().toStdString());
#endif
    expect(path.is_absolute() && path.root_name()!="W:" && path.root_name()!="w:","unsafe fixture path");return path;
}
class Clock final:public IWallClock {
public:
    std::chrono::system_clock::time_point time=std::chrono::sys_days(std::chrono::year{2026}/10/8)+12h+1min;
    std::chrono::system_clock::time_point now()const override{return time;}
};

// Synthetic persistent backend; the actual AtomicStore binding/record codec
// is exercised without native protected-store access or existing secrets.
class FloorBackend final:public IManifestVersionRecordBackend {
public:
    explicit FloorBackend(std::filesystem::path directory):directory_(std::move(directory)){}
    ManifestVersionRecordBackendLoad load(const std::string_view key)override
    {
        const auto row=read(key);
        if(row.error!=ManifestVersionRecordBackendError::None)return{.error=row.error};
        if(deleteAfterSuccessfulLoads>0U && --deleteAfterSuccessfulLoads==0U) {
            expect(storage::removeFile(path(key))==storage::RemoveFileError::None,"deterministic floor deletion failed");
            ++simulatedDeletions;
        }
        return{.record=SecretBytes(row.record),.error=ManifestVersionRecordBackendError::None};
    }
    ManifestVersionRecordBackendError addIfAbsent(const std::string_view key,const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding)override
    {
        const auto row=read(key);
        if(row.error==ManifestVersionRecordBackendError::None)return ManifestVersionRecordBackendError::Conflict;
        if(row.error!=ManifestVersionRecordBackendError::NotFound)return ManifestVersionRecordBackendError::Failure;
        return write(key,record,binding);
    }
    ManifestVersionRecordBackendError replaceIfBindingMatches(const std::string_view key,const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expected,const std::span<const std::uint8_t> replacement)override
    {
        const auto row=read(key);
        if(row.error!=ManifestVersionRecordBackendError::None)return ManifestVersionRecordBackendError::Failure;
        if(!std::ranges::equal(row.binding,expected))return ManifestVersionRecordBackendError::Conflict;
        return write(key,record,replacement);
    }
    ManifestVersionRecordBackendError removeIfBindingMatches(const std::string_view key,const std::span<const std::uint8_t> binding)override
    {
        ++removeCalls;
        const auto row=read(key);
        if(row.error!=ManifestVersionRecordBackendError::None)return row.error;
        if(!std::ranges::equal(row.binding,binding))return ManifestVersionRecordBackendError::Conflict;
        return storage::removeFile(path(key))==storage::RemoveFileError::None
            ?ManifestVersionRecordBackendError::None:ManifestVersionRecordBackendError::Failure;
    }
    std::filesystem::path path(const std::string_view key)const{return directory_/(std::string(key)+".fixture-floor.json");}
    std::size_t writes{0U},removeCalls{0U},deleteAfterSuccessfulLoads{0U},simulatedDeletions{0U};
    bool failLoads{false};
private:
    struct Row{std::vector<std::uint8_t> record,binding;ManifestVersionRecordBackendError error{ManifestVersionRecordBackendError::NotFound};};
    Row read(const std::string_view key)const
    {
        if(failLoads)return{.error=ManifestVersionRecordBackendError::Failure};
        const auto loaded=storage::readFileBounded(path(key),4096U);
        if(loaded.error==storage::BoundedReadError::NotFound)return{};
        if(!loaded.loaded())return{.error=ManifestVersionRecordBackendError::Failure};
        try{
            const auto value=Json::parse(loaded.bytes.begin(),loaded.bytes.end());
            if(!value.is_object() || value.size()!=2U || !value.contains("record") || !value.contains("binding"))
                return{.error=ManifestVersionRecordBackendError::Failure};
            return{value["record"].get<std::vector<std::uint8_t>>(),value["binding"].get<std::vector<std::uint8_t>>(),ManifestVersionRecordBackendError::None};
        }catch(...){return{.error=ManifestVersionRecordBackendError::Failure};}
    }
    ManifestVersionRecordBackendError write(const std::string_view key,const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding)
    {
        const auto raw=Json{{"record",std::vector<std::uint8_t>(record.begin(),record.end())},
            {"binding",std::vector<std::uint8_t>(binding.begin(),binding.end())}}.dump();
        if(storage::atomicWriteFile(path(key),std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(raw.data()),raw.size()))
            !=storage::AtomicWriteError::None)return ManifestVersionRecordBackendError::Failure;
        ++writes;return ManifestVersionRecordBackendError::None;
    }
    std::filesystem::path directory_;
};
class DefaultExistingStore final:public IManifestVersionStore {
public:
    explicit DefaultExistingStore(IManifestVersionStore& store):store_(store){}
    VersionRecordPresence recordPresence(const std::string_view id)override{return store_.recordPresence(id);}
    VersionDecision checkAndAdvance(const std::string_view id,const std::uint64_t version,
        const std::span<const std::uint8_t,32> digest)override
    {++advanceCalls;return store_.checkAndAdvance(id,version,digest);}
    // Intentionally lacks checkExisting: unsupported stores must not receive
    // their mutating fallback operation during cache-only verification.
    std::size_t advanceCalls{0U};
private:
    IManifestVersionStore& store_;
};
struct CredentialState {
    std::string device{Device},profile{Profile};
    DeviceCredentialStoreError error{DeviceCredentialStoreError::None};
    bool throws{false};
    std::atomic<std::size_t> loads{0U},saves{0U},clears{0U};
};
class Credentials final:public IDeviceCredentialStore {
public:
    explicit Credentials(std::shared_ptr<CredentialState> state):state_(std::move(state)){}
    DeviceCredentialStoreError save(const EnrolledDeviceCredentials&)override{++state_->saves;return DeviceCredentialStoreError::StorageFailure;}
    DeviceCredentialLoad load()override
    {
        ++state_->loads;if(state_->throws)throw std::runtime_error("synthetic protected credential read error");
        if(state_->error!=DeviceCredentialStoreError::None)return{.error=state_->error};
        // A protected-store fake supplies only canonical public binding fields;
        // no private credential/key content is created or consumed by this test.
        EnrolledDeviceCredentials value;value.deviceId=state_->device;value.profileId=state_->profile;
        return{.credentials=std::move(value)};
    }
    DeviceCredentialClearDecision clearAuthorized(const AuthorizedDeviceCredentialClear&)override
    {++state_->clears;return DeviceCredentialClearDecision::Failure;}
private:
    std::shared_ptr<CredentialState> state_;
};
struct Context {
    QTemporaryDir temporary;
    std::filesystem::path root{temporaryPath(temporary)};
    std::shared_ptr<Clock> clock{std::make_shared<Clock>()};
    std::chrono::steady_clock::time_point steady{100s};
    FloorBackend backend{root/"floor"};
    std::shared_ptr<ManifestVersionAtomicStore> floor{std::make_shared<ManifestVersionAtomicStore>(backend)};
    std::shared_ptr<CredentialState> credentials{std::make_shared<CredentialState>()};
    std::unique_ptr<IClientLifecycleRuntime> runtime;
    Context(){seed();runtime=makeRuntime();}
    std::string id(const std::string_view device=Device)const{return *signedEnvelopeStateId("devour-subscription",2U,device);}
    FileManifestCache cache()const{return FileManifestCache(root/"subscription",64U*1024U);}
    std::filesystem::path floorPath()const{return backend.path(*storage::profileStorageKey(id()));}
    void seed()
    {
        SignedPolicyTrustService envelope({.currentClientVersion={0,3,47},.deviceId=std::string(Device)},
            {{std::string(KeyId),PublicKey}},*floor,*clock);
        ClientSubscriptionTrustService trust(envelope,{.expectedDeviceId=std::string(Device)});
        const auto value=fixture().dump();
        expect(trust.acceptSubscription(value).accepted(),"genuine signed fixture could not seed protected floor");
        expect(cache().store(id(),value)==ManifestCacheError::None,"fixture cache seed failed");
    }
    std::unique_ptr<IClientLifecycleRuntime> makeRuntime(std::shared_ptr<IManifestVersionStore> store={})
    {
        return makeCachedSubscriptionOnlyRuntime({.rootDirectory=root,.signingKeys={{std::string(KeyId),PublicKey}},
            .currentClientVersion={0,3,47},.wallClock=clock,.steadyClock=[this]{return steady;}},
            std::make_unique<Credentials>(credentials),store ? std::move(store) : floor);
    }
};

void serviceFailureRetainsIndependentSignedSubscription()
{
    Context context;
    const auto writes=context.backend.writes;
    const auto bootstrap=context.runtime->bootstrap();
    expect(bootstrap.state==EnrollmentState::RecoveryRequired && bootstrap.initializationFailure && bootstrap.serviceUnavailable &&
        !bootstrap.profileReady && !bootstrap.connectionProfile && bootstrap.connectionCandidates.empty() &&
        bootstrap.credentialIdentityEvaluated && bootstrap.enrolledDeviceId==Device,"cache-only bootstrap fabricated VPN readiness or lost protected device identity");
    expect(bootstrap.activationError==ProfileActivationError::None && bootstrap.agentError==devour::agent::LocalAgentError::None,
        "cache-only bootstrap reported an activation attempt that never occurred");
    expect(context.runtime->retryCompositionOnBootstrap() && context.runtime->signedSubscriptionRefreshEnabled(),"degraded runtime cannot retry normal composition");
    const auto cached=context.runtime->loadCachedSubscriptionMetadata();
    expect(cached.authenticated && cached.freshSigned && cached.signedValue && cached.signedValue->version==45U && !cached.legacyValue,
        "VPN service absence hid independently signed account subscription");
    const auto refreshed=context.runtime->refreshSubscriptionMetadata();
    expect(refreshed.freshSigned && refreshed.apiError==ClientApiError::TransportFailure && !refreshed.capabilityUnavailable &&
        refreshed.freshnessDeadline==cached.freshnessDeadline,"sealed failed transport discarded local authority or renewed lease");
    expect(context.backend.writes==writes && context.backend.removeCalls==0U && context.credentials->saves==0U && context.credentials->clears==0U,
        "cache-only verification mutated protected floor/credentials");
}
void observationalStatusPreservesEnrollmentWhenTheAgentIsUnavailable()
{
    Context context;
    const auto writes=context.backend.writes;
    const auto observed=context.runtime->observe();
    expect(observed.state==EnrollmentState::RecoveryRequired && observed.initializationFailure &&
        observed.serviceUnavailable && observed.error==EnrollmentLifecycleError::None &&
        observed.credentialIdentityEvaluated && observed.enrolledDeviceId==Device && !observed.profileReady,
        "observational degraded runtime lost the existing identity or reported enrollment session loss");
    context.runtime.reset();
    ClientLifecycleController lifecycle([&]{return context.makeRuntime();});
    lifecycle.start(true);
    waitUntil([&]{return lifecycle.state()==QStringLiteral("recovery_required") && !lifecycle.busy();},
        "observational unavailable-agent status did not finish");
    expect(lifecycle.state()==QStringLiteral("recovery_required") && lifecycle.error()==QStringLiteral("service_unavailable") &&
        !lifecycle.needsAccessKey() && !lifecycle.recoverable() && lifecycle.subscriptionAudience()==Device &&
        !lifecycle.profileReady() && !lifecycle.connectionProfile(),
        "--status asked an enrolled device for a key after a local agent admission failure");
    expect(context.backend.writes==writes && context.backend.removeCalls==0U &&
        context.credentials->saves==0U && context.credentials->clears==0U,
        "observational recovery changed credentials or a protected subscription floor");
}
void attachedLifecycleKeepsSignedCardWithoutVpnProfileAndRetriesComposition()
{
    Context context;
    context.runtime.reset();
    context.steady=std::chrono::steady_clock::now();
    const auto writes=context.backend.writes;
    std::atomic<int> compositions{0};
    const CatalogRefreshSchedule schedule{
        .regularInterval=1h,.initialRetry=1h,.maximumRetry=1h,.expirySafetyMargin=0ms,
        .minimumInterval=5ms,.eventMinimumInterval=5ms,.eventJitterMaximum=0ms,.startupJitterMaximum=0ms};
    ClientLifecycleController lifecycle([&]{++compositions;return context.makeRuntime();},schedule,
        [](std::chrono::milliseconds){return 0ms;});
    lifecycle.setSubscriptionRefreshSchedule({.regularInterval=5min,.initialRetry=5min,.maximumRetry=5min,.minimumInterval=1s});
    std::vector<QUrl> opened;
    ClientSubscriptionController card(lifecycle,{
        .wallNow=[&]{return context.clock->now();},.steadyNow=[&]{return context.steady;},
        .openUrl=[&](const QUrl& url){opened.push_back(url);return true;}});
    card.setLocale(QStringLiteral("en"));
    lifecycle.start();
    waitUntil([&]{return compositions.load()==1 && !lifecycle.busy() && !lifecycle.signedSubscriptionBusy() &&
        lifecycle.subscriptionSnapshot().apiError==ClientApiError::TransportFailure && card.renewAvailable();},
        "attached signed card did not survive typed service-unavailable bootstrap");
    const auto value=card.subscription();
    expect(lifecycle.state()==QStringLiteral("recovery_required") && lifecycle.error()==QStringLiteral("service_unavailable") &&
        !lifecycle.profileReady() && !lifecycle.connectionProfile() && lifecycle.connectionCandidates().empty() &&
        !lifecycle.connectionPolicy() && lifecycle.subscriptionAudience()==Device,
        "signed account metadata repaired/fabricated VPN readiness or lost typed service reason");
    expect(value.value(QStringLiteral("available")).toBool() && value.value(QStringLiteral("signed")).toBool() &&
        value.value(QStringLiteral("fresh")).toBool() && value.value(QStringLiteral("title")).toString()==QStringLiteral("Fixture plan") &&
        card.renewSubscription() && opened.size()==1U && opened.front().toString()==QStringLiteral("https://t.me/fixture_bot?start=topup_fixture"),
        "attached genuine signed card could not open its rechecked renewal action");
    const auto original=lifecycle.subscriptionSnapshot();
    context.clock->time-=1min;
    lifecycle.start();
    waitUntil([&]{return compositions.load()==2 && !lifecycle.busy() && !lifecycle.signedSubscriptionBusy() && card.renewAvailable();},
        "subsequent start did not retry the normal runtime factory");
    const auto identityLoads=context.credentials->loads.load();
    card.refresh();
    waitUntil([&]{return context.credentials->loads.load()>identityLoads && !lifecycle.signedSubscriptionBusy() && card.renewAvailable();},
        "recreated cache-only runtime did not publish a newly reauthenticated local cache");
    expect(lifecycle.error()==QStringLiteral("service_unavailable") && !lifecycle.profileReady() && !lifecycle.connectionProfile() &&
        lifecycle.subscriptionSnapshot().freshnessDeadline==original.freshnessDeadline &&
        lifecycle.subscriptionSnapshot().actionableDeadline==original.actionableDeadline &&
        context.backend.writes==writes && context.backend.removeCalls==0U && context.credentials->saves==0U && context.credentials->clears==0U,
        "factory retry renewed immutable lease, fabricated readiness or mutated protected credentials/floor");
    context.steady=*original.actionableDeadline+1s;
    card.reevaluateNotifications();
    expect(!card.renewAvailable() && !card.renewSubscription() && opened.size()==1U,
        "factory retry plus wall rollback revived a consumed signed action lease");
}
void expiredCacheIsInformationalWithoutImplicitLegacy()
{
    Context context;
    context.clock->time+=5min;context.steady+=5min;
    const auto cached=context.runtime->loadCachedSubscriptionMetadata();
    expect(cached.authenticated && cached.available && !cached.freshSigned && cached.trustError==SignedPolicyError::Expired &&
        cached.legacyFallbackBlocked && !cached.legacyValue,"expired account cache acquired new authority or lost provenance");
    const auto refreshed=context.runtime->refreshSubscriptionMetadata();
    expect(refreshed.signedValue && !refreshed.freshSigned && refreshed.apiError==ClientApiError::TransportFailure &&
        refreshed.legacyApiError==ClientApiError::None && !refreshed.legacyValue,"cache-only refresh negotiated unsigned fallback");
}
void corruptCacheAndMissingCacheCannotAcquireAuthority()
{
    Context context;
    auto bad=fixture();bad["subscription"]["auto_renew"]=false;
    expect(context.cache().store(context.id(),bad.dump())==ManifestCacheError::None,"fixture tamper failed");
    const auto corrupted=context.runtime->loadCachedSubscriptionMetadata();
    expect(!corrupted.authenticated && !corrupted.available && corrupted.trustError==SignedPolicyError::BadSignature &&
        corrupted.legacyFallbackBlocked,"corrupt cached bytes acquired degraded authority");
    expect(context.cache().remove(context.id())==ManifestCacheError::None,"fixture cache removal failed");
    context.runtime=context.makeRuntime();
    const auto missing=context.runtime->refreshSubscriptionMetadata();
    expect(!missing.available && missing.cacheError==ManifestCacheError::NotFound && missing.legacyFallbackBlocked && !missing.legacyValue &&
        missing.apiError==ClientApiError::TransportFailure,"missing cache with Present floor used implicit legacy/direct transport");
}
void lostFloorDoesNotRecreateProtectedRecordFromCache()
{
    Context context;
    const auto writes=context.backend.writes;
    expect(storage::removeFile(context.floorPath())==storage::RemoveFileError::None,"unable to remove exact synthetic floor record");
    const auto cached=context.runtime->loadCachedSubscriptionMetadata();
    expect(!cached.available && !cached.authenticated && cached.legacyFallbackBlocked &&
        cached.signedFloorPresence==VersionRecordPresence::Absent && cached.trustError==SignedPolicyError::VersionStoreFailure,
        "lost floor allowed cache-only trust bootstrap");
    const auto refreshed=context.runtime->refreshSubscriptionMetadata();
    expect(!refreshed.available && !refreshed.legacyValue && refreshed.apiError==ClientApiError::TransportFailure &&
        context.floor->recordPresence(context.id())==VersionRecordPresence::Absent && context.backend.writes==writes,
        "cache-only refresh created/reset lost floor or negotiated legacy");
}
void deletedFloorBetweenPresenceAndVerificationCannotBeRecreated()
{
    for(const auto successfulLoads:{1U,2U}) {
        Context context;
        const auto writes=context.backend.writes;
        context.backend.deleteAfterSuccessfulLoads=successfulLoads;
        const auto rejected=context.runtime->loadCachedSubscriptionMetadata();
        expect(context.backend.simulatedDeletions==1U && !rejected.available && !rejected.authenticated && !rejected.freshSigned &&
            rejected.trustError==SignedPolicyError::VersionStoreFailure && rejected.legacyFallbackBlocked,
            "floor removed after Present preflight acquired cache-only authority");
        expect(context.floor->recordPresence(context.id())==VersionRecordPresence::Absent && context.backend.writes==writes &&
            context.backend.removeCalls==0U,"verification recreated/wrote/reset a floor removed after Present preflight");
        const auto refreshed=context.runtime->refreshSubscriptionMetadata();
        expect(!refreshed.available && !refreshed.legacyValue && !refreshed.durableModifiedResponse && context.backend.writes==writes,
            "sealed refresh recreated deleted floor or negotiated implicit compatibility");
    }
}
void unsupportedExistingOnlyVerificationStaysClosed()
{
    Context context;
    const auto writes=context.backend.writes;
    auto unsupported=std::make_shared<DefaultExistingStore>(*context.floor);
    context.runtime=context.makeRuntime(unsupported);
    const auto rejected=context.runtime->loadCachedSubscriptionMetadata();
    expect(rejected.signedFloorPresence==VersionRecordPresence::Present && !rejected.available && !rejected.authenticated &&
        rejected.trustError==SignedPolicyError::VersionStoreFailure && rejected.legacyFallbackBlocked,
        "unsupported existing-only check treated protected presence as exact cache authorization");
    const auto refreshed=context.runtime->refreshSubscriptionMetadata();
    expect(!refreshed.freshSigned && !refreshed.legacyValue && unsupported->advanceCalls==0U &&
        context.backend.writes==writes && context.backend.removeCalls==0U,
        "unsupported read-only verification fell back to mutating checkAndAdvance");
}
void newerCacheCannotAdvanceLowerExistingFloor()
{
    Context context;
    expect(storage::removeFile(context.floorPath())==storage::RemoveFileError::None,"exact synthetic floor setup removal failed");
    const std::array<std::uint8_t,32> syntheticDigest{};
    expect(context.floor->checkAndAdvance(context.id(),44U,syntheticDigest)==VersionDecision::Advanced,
        "synthetic lower floor setup failed");
    const auto writes=context.backend.writes;
    const auto rejected=context.runtime->loadCachedSubscriptionMetadata();
    expect(!rejected.authenticated && !rejected.freshSigned && !rejected.available && rejected.legacyFallbackBlocked &&
        rejected.trustError==SignedPolicyError::VersionStoreFailure,"higher cached version advanced lower protected floor without network authority");
    expect(context.floor->checkExisting(context.id(),44U,syntheticDigest)==VersionDecision::Idempotent && context.backend.writes==writes &&
        context.backend.removeCalls==0U,"higher cached candidate changed the retained lower protected floor");
    expect(!context.runtime->refreshSubscriptionMetadata().available && context.backend.writes==writes,
        "sealed refresh advanced a lower floor using cache-only bytes");
}
void unreadableOrCorruptFloorRemainsClosed()
{
    Context context;
    context.backend.failLoads=true;
    auto failed=context.runtime->loadCachedSubscriptionMetadata();
    expect(!failed.available && failed.signedFloorPresence==VersionRecordPresence::Failure &&
        failed.trustError==SignedPolicyError::VersionStoreFailure,"unreadable protected floor became absence");
    context.backend.failLoads=false;
    std::ofstream corrupt(context.floorPath(),std::ios::binary|std::ios::trunc);corrupt<<"{}";corrupt.close();
    failed=context.runtime->refreshSubscriptionMetadata();
    expect(!failed.authenticated && !failed.freshSigned && failed.signedFloorPresence==VersionRecordPresence::Failure &&
        !failed.legacyValue,"corrupt protected record acquired degraded authority");
}
void protectedIdentityLossClearsPreviouslyVisibleAuthority()
{
    Context context;
    expect(context.runtime->loadCachedSubscriptionMetadata().freshSigned,"initial cache failed");
    context.credentials->error=DeviceCredentialStoreError::NotFound;
    const auto bootstrap=context.runtime->bootstrap();
    expect(bootstrap.credentialIdentityEvaluated && bootstrap.enrolledDeviceId.empty() && bootstrap.serviceUnavailable &&
        bootstrap.credentialStoreError==DeviceCredentialStoreError::NotFound,"credential loss left stale independent audience");
    const auto cleared=context.runtime->loadCachedSubscriptionMetadata();
    expect(!cleared.available && cleared.audience.empty() && !cleared.signedValue && !cleared.legacyValue &&
        cleared.apiError==ClientApiError::InvalidRequest,"lost protected identity leaked previous signed snapshot");
    context.credentials->error=DeviceCredentialStoreError::None;context.credentials->device=OtherDevice;
    const auto changed=context.runtime->refreshSubscriptionMetadata();
    expect(changed.audience==OtherDevice && !changed.available && !changed.signedValue && changed.legacyFallbackBlocked,
        "new protected device inherited old device subscription");
}
void bothBindingUuidsAndCredentialErrorsAreValidated()
{
    for(const bool invalidProfile:{false,true}) {
        Context context;
        if(invalidProfile)context.credentials->profile="invalid-profile";else context.credentials->device="../device";
        const auto bootstrap=context.runtime->bootstrap();
        expect(bootstrap.enrolledDeviceId.empty() && bootstrap.credentialIdentityEvaluated &&
            bootstrap.credentialStoreError==DeviceCredentialStoreError::InvalidRecord,"noncanonical protected binding was used as audience");
        expect(!context.runtime->refreshSubscriptionMetadata().available,"invalid binding reached signed cache authority");
    }
    Context context;context.credentials->throws=true;
    expect(context.runtime->bootstrap().credentialStoreError==DeviceCredentialStoreError::StorageFailure,
        "credential exception escaped instead of fixed typed failure");
    expect(!context.runtime->loadCachedSubscriptionMetadata().available,"failed credential read retained authority");
}
void wallRollbackAndSealedRefreshCannotRenewCachedLease()
{
    Context context;
    const auto original=context.runtime->loadCachedSubscriptionMetadata();
    context.steady+=241s;context.clock->time-=1min;
    const auto expired=context.runtime->refreshSubscriptionMetadata();
    expect(expired.signedValue->dataFreshAt(context.clock->now()) && !expired.freshSigned &&
        expired.freshnessDeadline==original.freshnessDeadline && expired.actionableDeadline==original.actionableDeadline,
        "sealed transport refresh revived immutable cached lease after synthetic wall rollback");
    expect(!context.runtime->loadCachedSubscriptionMetadata().freshSigned,"degraded cache reread revived expired lease");
}
void allOtherOperationsRemainUnavailableAndReadOnly()
{
    Context context;
    const auto writes=context.backend.writes;
    expect(!context.runtime->profileRefreshEnabled() && !context.runtime->catalogRefreshEnabled() && !context.runtime->metadataRefreshEnabled() &&
        !context.runtime->policyRefreshEnabled(),"narrow degraded runtime enabled unrelated subsystems");
    expect(!context.runtime->refreshProfile().profileReady && context.runtime->activate("synthetic-unconsumed-input").initializationFailure &&
        context.runtime->recover().initializationFailure && !context.runtime->deactivate().profileReady &&
        !context.runtime->refreshSubscription().has_value() && !context.runtime->refreshExits().has_value(),
        "narrow degraded runtime accepted an operation requiring VPN/API composition");
    expect(context.backend.writes==writes && context.backend.removeCalls==0U && context.credentials->saves==0U && context.credentials->clears==0U,
        "unavailable command mutated credentials/floor");
}
} // namespace
int main(int argc,char* argv[])
{
    QCoreApplication application(argc,argv);
    QTemporaryDir settingsDirectory(QDir::tempPath()+QStringLiteral("/devour-cache-only-settings-XXXXXX"));
    if(!settingsDirectory.isValid()){std::cerr<<"offline settings directory unavailable\n";return 1;}
    QCoreApplication::setOrganizationName(QStringLiteral("DevourOfflineTests"));
    QCoreApplication::setApplicationName(QStringLiteral("CachedSubscriptionOnlyRuntime"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settingsDirectory.path()+QStringLiteral("/user"));
    QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,settingsDirectory.path()+QStringLiteral("/system"));
    const std::vector<std::pair<const char*,std::function<void()>>> tests{
        {"service failure preserves independent signed subscription",serviceFailureRetainsIndependentSignedSubscription},
        {"observational service failure retains enrollment without asking for a key",observationalStatusPreservesEnrollmentWhenTheAgentIsUnavailable},
        {"attached signed card without VPN profile retries composition",attachedLifecycleKeepsSignedCardWithoutVpnProfileAndRetriesComposition},
        {"expired cache remains informational no legacy",expiredCacheIsInformationalWithoutImplicitLegacy},
        {"corrupt and missing cache stay closed",corruptCacheAndMissingCacheCannotAcquireAuthority},
        {"lost floor is never recreated from local cache",lostFloorDoesNotRecreateProtectedRecordFromCache},
        {"Present then deleted floor never recreates during verify",deletedFloorBetweenPresenceAndVerificationCannotBeRecreated},
        {"unsupported existing-only verification stays closed",unsupportedExistingOnlyVerificationStaysClosed},
        {"newer cached version cannot advance lower floor",newerCacheCannotAdvanceLowerExistingFloor},
        {"unreadable corrupt protected floor stays closed",unreadableOrCorruptFloorRemainsClosed},
        {"protected identity loss clears previous audience",protectedIdentityLossClearsPreviouslyVisibleAuthority},
        {"canonical device profile bindings credential errors",bothBindingUuidsAndCredentialErrorsAreValidated},
        {"sealed refresh wall rollback does not renew lease",wallRollbackAndSealedRefreshCannotRenewCachedLease},
        {"unrelated operations disabled no native dependencies",allOtherOperationsRemainUnavailableAndReadOnly},
    };
    std::size_t passed=0U;
    for(const auto& [name,test]:tests){try{test();++passed;std::cout<<"[PASS] "<<name<<'\n';}
        catch(const std::exception& error){std::cerr<<"[FAIL] "<<name<<": "<<error.what()<<'\n';}}
    std::cout<<passed<<'/'<<tests.size()<<" tests passed\n";return passed==tests.size()?0:1;
}
