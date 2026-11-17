#include "app/SignedSubscriptionRuntime.h"
#include "profile/ManifestVersionAtomicStore.h"
#include "profile/StorageSupport.h"

#include <QTemporaryDir>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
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
using Json = nlohmann::json;
using namespace devour::app;
using namespace devour::client;
using namespace devour::profile;
using namespace std::chrono_literals;
constexpr std::string_view Device = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view OtherDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view KeyId = "rfc8032-w1-c4-c5-test";
// Public RFC8032 section7.1 TEST1 synthetic vector, not production material.
constexpr std::array<std::uint8_t,32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

Json fixture(const std::string_view name)
{
#ifdef DEVOUR_W1_FIXTURE_DIR
    const auto path = std::filesystem::path(DEVOUR_W1_FIXTURE_DIR) / name;
#else
    const auto path = std::filesystem::path(__FILE__).parent_path().parent_path() / "fixtures" / "w1" / name;
#endif
    std::ifstream input(path,std::ios::binary);
    expect(input.good(),"missing public subscription fixture: " + path.string());
    return Json::parse(input);
}
Json document() { return fixture("subscription-golden.json"); }
Json sign(Json value)
{
    value.erase("signature");
    const auto payload = value.dump();
    using Key = std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
    using Md = std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,Seed.data(),Seed.size()),EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(),nullptr,nullptr,nullptr,key.get()) == 1,"test signing init failed");
    std::array<std::uint8_t,64> signature{}; std::size_t size = signature.size();
    expect(EVP_DigestSign(context.get(),signature.data(),&size,reinterpret_cast<const unsigned char*>(payload.data()),
        payload.size()) == 1 && size == signature.size(),"test signing failed");
    std::string encoded(88U,'\0');
    expect(EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),signature.data(),
        static_cast<int>(signature.size())) == 88,"test signature encoding failed");
    value["signature"] = {{"alg","ed25519"},{"canonicalization","devour-json-v1"},{"key_id",KeyId},{"value",encoded}};
    return value;
}

std::filesystem::path temporaryPath(const QTemporaryDir& directory)
{
    expect(directory.isValid(),"fixture temporary directory unavailable");
#ifdef _WIN32
    const auto path = std::filesystem::path(directory.path().toStdWString()).make_preferred();
#else
    const auto path = std::filesystem::path(directory.path().toStdString());
#endif
    expect(path.is_absolute() && path.root_name() != "W:" && path.root_name() != "w:","unsafe fixture directory");
    return path;
}
class Clock final : public IWallClock {
public:
    std::chrono::system_clock::time_point time = std::chrono::sys_days(std::chrono::year{2026}/10/8) + 12h + 1min;
    std::chrono::system_clock::time_point now() const override { return time; }
};

// Persistent synthetic backend for the actual protected-record codec/CAS
// policy. It tests restart/storage faults, not native DPAPI security or IPC.
class FixtureFloorBackend final : public IManifestVersionRecordBackend {
public:
    explicit FixtureFloorBackend(std::filesystem::path directory) : directory_(std::move(directory)) {}
    ManifestVersionRecordBackendLoad load(const std::string_view key) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return {.error=row.error};
        return {.record=SecretBytes(row.record),.error=ManifestVersionRecordBackendError::None};
    }
    ManifestVersionRecordBackendError addIfAbsent(const std::string_view key,const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    {
        const auto row = read(key);
        if (row.error == ManifestVersionRecordBackendError::None) return ManifestVersionRecordBackendError::Conflict;
        if (row.error != ManifestVersionRecordBackendError::NotFound) return ManifestVersionRecordBackendError::Failure;
        return write(key,record,binding);
    }
    ManifestVersionRecordBackendError replaceIfBindingMatches(const std::string_view key,const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expected,const std::span<const std::uint8_t> replacement) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return ManifestVersionRecordBackendError::Failure;
        if (!std::ranges::equal(row.binding,expected)) return ManifestVersionRecordBackendError::Conflict;
        return write(key,record,replacement);
    }
    ManifestVersionRecordBackendError removeIfBindingMatches(const std::string_view key,const std::span<const std::uint8_t> binding) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return row.error;
        if (!std::ranges::equal(row.binding,binding)) return ManifestVersionRecordBackendError::Conflict;
        return storage::removeFile(path(key)) == storage::RemoveFileError::None
            ? ManifestVersionRecordBackendError::None : ManifestVersionRecordBackendError::Failure;
    }
    bool failLoads{false};
    std::filesystem::path path(const std::string_view key) const
    { return directory_ / (std::string(key) + ".fixture-floor.json"); }
private:
    struct Row {
        std::vector<std::uint8_t> record,binding;
        ManifestVersionRecordBackendError error{ManifestVersionRecordBackendError::NotFound};
    };
    Row read(const std::string_view key) const
    {
        if (failLoads) return {.error=ManifestVersionRecordBackendError::Failure};
        const auto loaded = storage::readFileBounded(path(key),4096U);
        if (loaded.error == storage::BoundedReadError::NotFound) return {};
        if (!loaded.loaded()) return {.error=ManifestVersionRecordBackendError::Failure};
        try {
            const auto value = Json::parse(loaded.bytes.begin(),loaded.bytes.end());
            if (!value.is_object() || value.size() != 2U || !value.contains("record") || !value.contains("binding"))
                return {.error=ManifestVersionRecordBackendError::Failure};
            return {value["record"].get<std::vector<std::uint8_t>>(),value["binding"].get<std::vector<std::uint8_t>>(),
                ManifestVersionRecordBackendError::None};
        } catch (...) { return {.error=ManifestVersionRecordBackendError::Failure}; }
    }
    ManifestVersionRecordBackendError write(const std::string_view key,const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding)
    {
        const auto raw = Json{{"record",std::vector<std::uint8_t>(record.begin(),record.end())},
            {"binding",std::vector<std::uint8_t>(binding.begin(),binding.end())}}.dump();
        return storage::atomicWriteFile(path(key),std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(raw.data()),raw.size())) == storage::AtomicWriteError::None
            ? ManifestVersionRecordBackendError::None : ManifestVersionRecordBackendError::Failure;
    }
    std::filesystem::path directory_;
};

class PresenceFaultStore final : public IManifestVersionStore {
public:
    explicit PresenceFaultStore(IManifestVersionStore& store) : store_(store) {}
    VersionRecordPresence recordPresence(const std::string_view id) override
    {
        if (throws) throw std::runtime_error("synthetic presence failure");
        return fails ? VersionRecordPresence::Failure : store_.recordPresence(id);
    }
    VersionDecision checkAndAdvance(const std::string_view id,const std::uint64_t version,
        const std::span<const std::uint8_t,32> hash) override { return store_.checkAndAdvance(id,version,hash); }
    bool fails{false},throws{false};
private:
    IManifestVersionStore& store_;
};
class DefaultPresenceStore final : public IManifestVersionStore {
public:
    explicit DefaultPresenceStore(IManifestVersionStore& store) : store_(store) {}
    VersionDecision checkAndAdvance(const std::string_view id,const std::uint64_t version,
        const std::span<const std::uint8_t,32> hash) override { return store_.checkAndAdvance(id,version,hash); }
private:
    IManifestVersionStore& store_;
};

class Transport final {
public:
    Transport() { modified(document()); }
    ClientApiResult<SignedResourceResponse> fetchSigned(const std::string_view etag)
    {
        etags.emplace_back(etag);
        if (signedThrows) throw std::runtime_error("synthetic signed fetch failure");
        return signedResponse;
    }
    ClientApiResult<SubscriptionStatus> fetchLegacy()
    {
        ++legacyCalls;
        if (legacyThrows) throw std::runtime_error("synthetic legacy fetch failure");
        return legacyResponse;
    }
    void modified(const Json& value) { signedResponse={.value=SignedResourceResponse{.available=true,.document=value.dump()}}; }
    void notModified() { signedResponse={.value=SignedResourceResponse{.available=true,.status=ProfileFetchStatus::NotModified}}; }
    void unavailable() { signedResponse={.value=SignedResourceResponse{}}; }
    void failure(const ClientApiError error=ClientApiError::TransportFailure) { signedResponse={.error=error}; }
    ClientApiResult<SignedResourceResponse> signedResponse;
    ClientApiResult<SubscriptionStatus> legacyResponse{.value=SubscriptionStatus{
        .available=true,.title="Public legacy fixture",.expiresAtUnixSeconds=1791716400,.usedBytes=100U,.limitBytes=1000U}};
    std::vector<std::string> etags;
    std::size_t legacyCalls{0U};
    bool signedThrows{false},legacyThrows{false};
};
struct Context {
    QTemporaryDir temporary;
    std::filesystem::path root{temporaryPath(temporary)};
    Clock clock;
    std::chrono::steady_clock::time_point steady{100s};
    FixtureFloorBackend backend{root/"floor"};
    ManifestVersionAtomicStore store{backend};
    PresenceFaultStore faultStore{store};
    Transport transport;
    std::unique_ptr<SignedSubscriptionRuntime> runtime;
    Context() { runtime=makeRuntime(faultStore); }
    std::unique_ptr<SignedSubscriptionRuntime> makeRuntime(IManifestVersionStore& floor)
    {
        return std::make_unique<SignedSubscriptionRuntime>(SignedSubscriptionConfiguration{
            .cacheDirectory=root/"subscription",.signingKeys={{std::string(KeyId),PublicKey}},.currentClientVersion={0,3,47}},
            floor,clock,[this](const auto etag){return transport.fetchSigned(etag);},
            [this]{return transport.fetchLegacy();},[this]{return steady;});
    }
    ClientSubscriptionResourceSnapshot refresh(const std::string_view device=Device) { return runtime->refresh(device); }
    ClientSubscriptionResourceSnapshot load(const std::string_view device=Device) { return runtime->loadCached(device); }
    FileManifestCache cache() const { return FileManifestCache(root/"subscription",64U*1024U); }
    std::string id(const std::string_view device=Device) const { return *signedEnvelopeStateId("devour-subscription",2U,device); }
};

void goldenCacheAndProtectedFloorRestart()
{
    Context context;
    const auto fresh=context.refresh();
    expect(fresh.authenticated && fresh.freshSigned && fresh.available && !fresh.legacyValue && fresh.signedValue->version==45U,
        "golden signed schema2 did not acquire authority");
    expect(fresh.provenance==SubscriptionProvenance::SignedSchema2 && fresh.legacyFallbackBlocked && context.transport.legacyCalls==0U,
        "signed acquisition retained legacy or fallback authority");
    expect(fresh.signedValue->paidExpiresAt>fresh.signedValue->metadataExpiresAt && fresh.signedValue->plan.titlesUtf8.size()==5U &&
        fresh.signedValue->traffic.deviceUsedBytes==268435456U,"typed paid/title/traffic projection changed");
    context.runtime.reset();
    FixtureFloorBackend restartedBackend(context.root/"floor");
    ManifestVersionAtomicStore restartedStore(restartedBackend);
    context.runtime=context.makeRuntime(restartedStore);
    const auto cached=context.load();
    expect(cached.authenticated && cached.freshSigned && context.transport.etags.size()==1U &&
        cached.signedFloorPresence==VersionRecordPresence::Present && !cached.durableModifiedResponse,
        "actual filecache/floor restart failed, fetched network or retained200 provenance");
    context.transport.notModified();
    expect(context.refresh().freshSigned,"authenticated304 failed after restart");
    expect(context.transport.etags.back()==fixture("subscription-golden-meta.json")["expected_etag"].get<std::string>(),
        "cache restart lost canonical conditional ETag");
}

void modifiedProvenanceAndUnconditionalRevalidationArePerCall()
{
    Context context;
    expect(context.refresh().durableModifiedResponse,"accepted durable200 lacks this-call provenance");
    expect(!context.load().durableModifiedResponse,"cached result retained a previous200 provenance marker");
    context.transport.notModified();
    expect(!context.refresh().durableModifiedResponse && !context.transport.etags.back().empty(),
        "304 retained200 provenance or omitted valid conditional hint");
    expect(!context.runtime->refresh(Device,true).durableModifiedResponse && context.transport.etags.back().empty(),
        "caller-forced request retained ETag or304 acquired Modified200 provenance");
    context.transport.failure();
    expect(!context.refresh().durableModifiedResponse,"transport failure retained200 provenance");
    context.transport.unavailable();
    expect(context.refresh().capabilityUnavailable,"withdrawal fixture failed");
    context.transport.notModified();
    const auto blocked=context.refresh();
    expect(blocked.capabilityUnavailable && !blocked.durableModifiedResponse && context.transport.etags.back().empty(),
        "local404 withdrawal sent conditional hint or304 cleared required revalidation");
    context.transport.modified(document());
    const auto repaired=context.refresh();
    expect(repaired.durableModifiedResponse && !repaired.capabilityUnavailable && context.transport.etags.back().empty(),
        "local404 did not request/authenticate/store unconditional sameversion200");
    context.faultStore.fails=true;
    const auto failedFloor=context.refresh();
    expect(!failedFloor.durableModifiedResponse && failedFloor.signedFloorPresence==VersionRecordPresence::Failure,
        "accepted body without intact protected floor acquired durable200 provenance");
    context.faultStore.fails=false;
    auto tampered=document();tampered["subscription"]["auto_renew"]=false;
    context.transport.modified(tampered);
    expect(!context.refresh().durableModifiedResponse,"unauthenticated Modified200 acquired provenance");
}

void firstUnavailableAllowsOnlyInformationalLegacy()
{
    Context context;
    context.transport.unavailable();
    const auto legacy=context.refresh();
    expect(legacy.provenance==SubscriptionProvenance::LegacyInformational && legacy.available && legacy.legacyValue &&
        !legacy.signedValue && !legacy.authenticated && !legacy.freshSigned && !legacy.actionableDeadline &&
        legacy.signedFloorPresence==VersionRecordPresence::Absent && context.transport.legacyCalls==1U,
        "clean first-use404 failed informational legacy compatibility");
    expect(context.cache().load(context.id()).error==ManifestCacheError::NotFound,"legacy entered signed document cache");
    context.transport.modified(document());
    const auto signedResult=context.refresh();
    expect(signedResult.freshSigned && !signedResult.legacyValue && signedResult.legacyFallbackBlocked,
        "schema2 acquisition failed to replace informational legacy");
}

void unavailableAfterSignedWithdrawsUntilModifiedDurableResponse()
{
    Context context;
    const auto original=context.refresh();
    context.transport.unavailable();
    auto blocked=context.refresh();
    expect(blocked.authenticated && blocked.available && blocked.signedValue && blocked.capabilityUnavailable &&
        !blocked.freshSigned && !blocked.legacyValue && context.transport.legacyCalls==0U,
        "postacquisition404 retained authority or downgraded signed display");
    expect(context.load().capabilityUnavailable && !context.load().freshSigned,"cache reread cleared unavailable latch");
    context.transport.notModified();
    blocked=context.refresh();
    expect(blocked.capabilityUnavailable && !blocked.freshSigned && blocked.actionableDeadline==original.actionableDeadline,
        "304 cleared404 latch or reanchored action authority");
    context.transport.failure();
    expect(context.refresh().capabilityUnavailable,"transport failure cleared404 latch");
    context.transport.modified(document());
    const auto recovered=context.refresh();
    expect(!recovered.capabilityUnavailable && recovered.freshSigned && recovered.freshnessDeadline==original.freshnessDeadline &&
        recovered.actionableDeadline==original.actionableDeadline,"durable sameversion200 failed repair or extended immutable lease");
    context.steady+=241s; context.clock.time-=1min;
    context.transport.unavailable(); expect(context.refresh().capabilityUnavailable,"second withdrawal fixture failed");
    context.transport.modified(document());
    const auto consumed=context.refresh();
    expect(!consumed.capabilityUnavailable && !consumed.freshSigned && consumed.actionableDeadline==original.actionableDeadline,
        "repairing404 with sameversion200 rearmed an already-consumed action lease");
}

void transportErrorsDoNotTriggerFallbackAndCanRetainValidCache()
{
    for (const auto error:{ClientApiError::TransportFailure,ClientApiError::Unauthorized,ClientApiError::RateLimited,ClientApiError::InvalidResponse}) {
        Context context;
        context.transport.failure(error);
        const auto failed=context.refresh();
        expect(!failed.available && failed.apiError==error && context.transport.legacyCalls==0U,"non404 error triggered legacy fallback");
    }
    Context context;
    expect(context.refresh().freshSigned,"initial acquisition failed");
    context.transport.failure();
    const auto retained=context.refresh();
    expect(retained.freshSigned && retained.apiError==ClientApiError::TransportFailure && !retained.capabilityUnavailable,
        "transport failure discarded still-valid authenticated cache");
}

void bare304AndUnsigned200NeverAuthorizeLegacy()
{
    Context context;
    context.transport.notModified();
    const auto bare=context.refresh();
    expect(!bare.available && bare.apiError==ClientApiError::InvalidResponse && context.transport.legacyCalls==0U,"bare304 manufactured authority");
    context.transport.unavailable();
    expect(!context.refresh().legacyValue && context.transport.legacyCalls==0U,"bad304 was hidden by next legacy fallback");
    Context unsignedContext;
    unsignedContext.transport.modified(Json{{"schema",1},{"available",true}});
    const auto unsignedResponse=unsignedContext.refresh();
    expect(!unsignedResponse.authenticated && unsignedResponse.trustError!=SignedPolicyError::None &&
        unsignedContext.transport.legacyCalls==0U,"schema1 returned to schema2 request triggered parser downgrade");
    unsignedContext.transport.unavailable();
    expect(unsignedContext.refresh().legacyFallbackBlocked && unsignedContext.transport.legacyCalls==0U,"unsigned200 followed404 triggered downgrade");
}

void immutableMetadataDeadlineSurvivesClockRollback()
{
    Context context;
    const auto original=context.refresh();
    context.steady+=241s;
    context.clock.time-=1min; // Fake fields only; no changes to this PC clock.
    context.transport.notModified();
    auto expired=context.refresh();
    expect(expired.authenticated && !expired.freshSigned && expired.freshnessDeadline==original.freshnessDeadline,
        "304 restarted metadata lease after synthetic wall rollback");
    context.transport.modified(document());
    expired=context.refresh();
    expect(!expired.freshSigned && expired.actionableDeadline==original.actionableDeadline,"sameversion200 restarted consumed lease");
    expect(!context.load().freshSigned,"same-process cache reread restarted consumed lease");
}

Json shortActive()
{
    auto value=document();
    value["expires_at"]="2026-10-08T12:10:00Z";
    value["subscription"]["expires_at"]="2026-10-08T12:02:00Z";
    value["subscription"]["grace_until"]="2026-10-08T12:04:00Z";
    return value;
}
void activeInnerDeadlineCannotReviveThroughOuterLongTTL()
{
    Context context;
    context.transport.modified(sign(shortActive()));
    const auto original=context.refresh();
    expect(original.freshSigned && original.actionableDeadline==context.steady+1min &&
        original.freshnessDeadline>original.actionableDeadline,"Active inner paid deadline not captured separately");
    context.steady+=61s;
    context.clock.time-=30s;
    context.transport.notModified();
    auto ended=context.refresh();
    expect(ended.signedValue->metadataFreshAt(context.clock.now()) && ended.signedValue->dataFreshAt(context.clock.now()) &&
        !ended.freshSigned && ended.actionableDeadline==original.actionableDeadline,
        "Active paid boundary revived through rollback under longer metadataTTL");
    context.transport.modified(sign(shortActive()));
    ended=context.refresh();
    expect(!ended.freshSigned && !context.load().freshSigned,"Active sameversion200/cache revived consumed inner authority");
    context.clock.time=std::chrono::sys_days(std::chrono::year{2026}/10/8)+12h+2min;
    auto grace=shortActive();
    grace["version"]=46U; grace["issued_at"]="2026-10-08T12:02:00Z";
    grace["subscription"]["as_of"]="2026-10-08T12:02:00Z";
    grace["subscription"]["entitlement_state"]="grace";
    context.transport.modified(sign(grace));
    const auto advanced=context.refresh();
    expect(advanced.freshSigned && advanced.actionableDeadline>context.steady,"new signed Grace revision could not acquire new authority");
}

void graceInnerDeadlineCannotReviveThroughOuterLongTTL()
{
    Context context;
    auto grace=shortActive();
    grace["subscription"]["expires_at"]="2026-10-08T11:59:00Z";
    grace["subscription"]["grace_until"]="2026-10-08T12:02:00Z";
    grace["subscription"]["entitlement_state"]="grace";
    context.transport.modified(sign(grace));
    const auto original=context.refresh();
    expect(original.freshSigned && original.actionableDeadline==context.steady+1min,"Grace deadline not bounded by graceUntil");
    context.steady+=61s; context.clock.time-=30s;
    context.transport.notModified();
    auto ended=context.refresh();
    expect(ended.signedValue->dataFreshAt(context.clock.now()) && !ended.freshSigned &&
        ended.actionableDeadline==original.actionableDeadline,"Grace boundary revived through304 wall rollback");
    context.transport.modified(sign(grace));
    expect(!context.refresh().freshSigned && !context.load().freshSigned,"Grace same200/cache rearmed consumed lease");
    auto suspended=grace;
    suspended["version"]=46U; suspended["subscription"]["entitlement_state"]="suspended";
    context.transport.modified(sign(suspended));
    const auto advanced=context.refresh();
    expect(advanced.freshSigned && advanced.actionableDeadline==advanced.freshnessDeadline,
        "new administrative Suspended revision did not use metadata action boundary");
}

void cacheLossPreservesFloorAndRejectsReplayAndDowngrade()
{
    Context context;
    expect(context.refresh().freshSigned,"initial acquisition failed");
    expect(context.cache().remove(context.id())==ManifestCacheError::None,"fixture cache removal failed");
    context.runtime=context.makeRuntime(context.faultStore);
    const auto lost=context.load();
    expect(!lost.authenticated && lost.legacyFallbackBlocked && lost.signedFloorPresence==VersionRecordPresence::Present,
        "cache loss forgot protected signed-capable marker");
    context.transport.unavailable();
    expect(context.refresh().capabilityUnavailable && context.transport.legacyCalls==0U,"missingcache+Present404 downgraded");
    auto replay=document(); replay["version"]=44U;
    context.transport.modified(sign(replay));
    const auto old=context.refresh();
    expect(!old.available && old.trustError==SignedPolicyError::Rollback,"cache deletion permitted signed replay");
    context.transport.modified(document());
    expect(context.refresh().freshSigned,"exact latest signed200 failed to repair cache/latch");
}

void expiredCacheRemainsAuthenticatedInformationalAndBlocksDowngrade()
{
    Context context;
    expect(context.refresh().freshSigned,"initial acquisition failed");
    context.clock.time+=5min; context.steady+=5min;
    context.runtime=context.makeRuntime(context.faultStore);
    const auto expired=context.load();
    expect(expired.authenticated && expired.available && !expired.freshSigned && expired.trustError==SignedPolicyError::Expired &&
        expired.legacyFallbackBlocked,"expired cache lost provenance or acquired fresh authority");
    context.transport.unavailable();
    const auto unavailable=context.refresh();
    expect(unavailable.signedValue && unavailable.capabilityUnavailable && context.transport.legacyCalls==0U,"expired404 downgraded signed cache");
}

void writeFailureLatchSurvives404And304UntilDurableModified200()
{
    Context context;
    std::ofstream blocker(context.root/"subscription",std::ios::binary); blocker<<"fixture blocker"; blocker.close();
    auto failed=context.refresh();
    expect(failed.authenticated && !failed.freshSigned && !failed.durableModifiedResponse && failed.cacheError!=ManifestCacheError::None &&
        failed.signedFloorPresence==VersionRecordPresence::Present,"failed durable store acquired signed authority");
    const auto error=failed.cacheError;
    context.transport.failure();
    failed=context.refresh();
    expect(!failed.freshSigned && failed.cacheError==error,"transport cleared cache write failure");
    context.transport.unavailable();
    failed=context.refresh();
    expect(failed.capabilityUnavailable && !failed.freshSigned && failed.cacheError==error && context.transport.legacyCalls==0U,
        "writefailure404 cleared latch or downgraded");
    context.transport.modified(document());
    failed=context.refresh();
    expect(failed.capabilityUnavailable && !failed.freshSigned && !failed.durableModifiedResponse && failed.cacheError==error,
        "modified200 without durable store cleared explicit404 withdrawal");
    expect(std::filesystem::remove(context.root/"subscription"),"unable to remove exact fixture blocker");
    context.transport.notModified();
    failed=context.refresh();
    expect(failed.capabilityUnavailable && !failed.freshSigned && failed.apiError==ClientApiError::InvalidResponse,
        "304 without durable authenticated cache repaired operator withdrawal");
    context.transport.modified(document());
    const auto recovered=context.refresh();
    expect(recovered.freshSigned && !recovered.capabilityUnavailable && recovered.durableModifiedResponse && recovered.cacheError==ManifestCacheError::None,
        "durable sameversionModified200 did not repair both failure latches");
}

void floorFailureExceptionAndDefaultCannotEnableFallback()
{
    for (const bool throws:{false,true}) {
        Context context;
        context.faultStore.fails=!throws; context.faultStore.throws=throws;
        context.transport.unavailable();
        const auto failed=context.refresh();
        expect(failed.signedFloorPresence==VersionRecordPresence::Failure && failed.trustError==SignedPolicyError::VersionStoreFailure &&
            !failed.available && failed.legacyFallbackBlocked && context.transport.legacyCalls==0U,"failed/throwing floor allowed legacy downgrade");
    }
    Context context;
    DefaultPresenceStore unsupported(context.store);
    context.runtime=context.makeRuntime(unsupported);
    context.transport.unavailable();
    expect(context.refresh().legacyFallbackBlocked && context.transport.legacyCalls==0U,"default unimplemented floor query allowed fallback");
}

void floorFailureNeedsAuthenticatedRevalidationToRestoreAuthority()
{
    Context context;
    expect(context.refresh().freshSigned,"initial acquisition failed");
    context.faultStore.fails=true; context.transport.failure();
    expect(!context.refresh().freshSigned,"failed floor query preserved new authority");
    context.faultStore.fails=false;
    expect(!context.refresh().freshSigned,"transport-only recovery bypassed failed floor revalidation latch");
    context.transport.modified(document());
    expect(context.refresh().freshSigned,"authenticated floor/cache revalidation failed to recover");
}

void corruptCacheAndProtectedRecordNeverFallback()
{
    Context context;
    expect(context.refresh().freshSigned,"initial acquisition failed");
    auto bad=document(); bad["subscription"]["auto_renew"]=false;
    expect(context.cache().store(context.id(),bad.dump())==ManifestCacheError::None,"fixture cache corruption failed");
    context.runtime=context.makeRuntime(context.faultStore); context.transport.unavailable();
    auto failed=context.refresh();
    expect(!failed.authenticated && !failed.freshSigned && failed.trustError==SignedPolicyError::BadSignature &&
        failed.cacheError==ManifestCacheError::None && context.transport.legacyCalls==0U,"corrupt cache acquired authority or downgraded");
    Context floor;
    expect(floor.refresh().freshSigned,"initial floor fixture failed");
    const auto key=*storage::profileStorageKey(floor.id());
    std::ofstream corrupted(floor.backend.path(key),std::ios::binary|std::ios::trunc); corrupted<<"{}"; corrupted.close();
    floor.runtime=floor.makeRuntime(floor.faultStore); floor.transport.unavailable();
    failed=floor.refresh();
    expect(!failed.freshSigned && failed.signedFloorPresence==VersionRecordPresence::Failure &&
        failed.trustError==SignedPolicyError::VersionStoreFailure && floor.transport.legacyCalls==0U,"corrupt protected record was treated as absent");
}

void tamperingConflictAndAudienceErrorsKeepOwnAuthority()
{
    Context context;
    const auto original=context.refresh();
    auto changed=document(); changed["subscription"]["auto_renew"]=false;
    context.transport.modified(changed);
    auto failed=context.refresh();
    expect(failed.signedValue->autoRenew && failed.trustError==SignedPolicyError::BadSignature && context.transport.legacyCalls==0U,
        "unsigned mutation replaced own signed value");
    context.transport.modified(sign(changed));
    failed=context.refresh();
    expect(failed.trustError==SignedPolicyError::VersionConflict && failed.freshnessDeadline==original.freshnessDeadline,
        "sameversion conflicting signed data acquired authority");
    context.transport.modified(document());
    const auto foreign=context.refresh(OtherDevice);
    expect(!foreign.available && foreign.trustError==SignedPolicyError::WrongAudience,"another device inherited signed subscription");
    changed=document(); changed["audience"]=OtherDevice; changed["version"]=1U;
    context.transport.modified(sign(changed));
    expect(context.refresh(OtherDevice).freshSigned,"independent device scope inherited unrelated floor");
    const auto own=context.load();
    expect(own.signedValue->audience==Device && own.signedValue->version==45U,"device switch destroyed original authenticated scope");
}

void semanticUnknownAndLongTTLDoNotCopyStatusAgeLimit()
{
    Context context;
    auto value=document(); value["expires_at"]="2026-10-09T12:00:00Z";
    context.transport.modified(sign(value));
    expect(context.refresh().freshSigned,"documented86400s metadataTTL rejected");
    context.clock.time+=10min; context.steady+=10min;
    context.transport.failure();
    expect(context.refresh().freshSigned,"subscription copied status300s age ceiling");
    value["version"]=46U;
    value["subscription"]["as_of"]="2026-10-08T11:59:59Z";
    context.transport.modified(sign(value));
    const auto unknown=context.refresh();
    expect(unknown.authenticated && unknown.signedValue && !unknown.freshSigned && !unknown.actionableDeadline &&
        unknown.signedValue->consistency!=SubscriptionConsistency::Consistent,"semantically old counters acquired fresh actions");
    context.transport.unavailable();
    expect(context.refresh().legacyFallbackBlocked && context.transport.legacyCalls==0U,"semantic unknown bypassed signed floor");
}

void canonicalEtagBodyLimitAndTransportExceptionsAreSafe()
{
    Context context;
    context.transport.signedResponse.value->etag="\"header-cannot-authorize\"";
    expect(context.refresh().freshSigned,"valid body rejected due nonauthoritative hint fixture");
    context.transport.notModified(); (void)context.refresh();
    expect(context.transport.etags.back()==fixture("subscription-golden-meta.json")["expected_etag"].get<std::string>(),
        "untrusted header replaced body-bound conditional ETag");
    Context oversized;
    oversized.transport.signedResponse.value->document=std::string(64U*1024U,' ')+document().dump();
    const auto rejected=oversized.refresh();
    expect(!rejected.authenticated && rejected.trustError==SignedPolicyError::DocumentTooLarge &&
        oversized.store.recordPresence(oversized.id())==VersionRecordPresence::Absent,"oversized body advanced protected floor");
    Context exceptions;
    exceptions.transport.signedThrows=true;
    expect(exceptions.refresh().apiError==ClientApiError::TransportFailure && exceptions.transport.legacyCalls==0U,"fetch exception leaked/fell back");
    exceptions.transport.signedThrows=false; exceptions.transport.unavailable(); exceptions.transport.legacyThrows=true;
    expect(exceptions.refresh().legacyApiError==ClientApiError::TransportFailure,"legacy exception not mapped to fixed typed error");
}

void accountRootAndBoundedDeviceScopeStayIsolated()
{
    Context accountA; expect(accountA.refresh().freshSigned,"accountA fixture failed");
    Context accountB; accountB.transport.unavailable();
    expect(accountB.refresh().legacyValue && accountB.transport.legacyCalls==1U,"another account root inherited schema2 floor");
    Context budget;
    for (std::uint64_t index=0U;index<32U;++index) {
        const auto suffix=std::to_string(index);
        const auto device="00000000-0000-4000-8000-"+std::string(12U-suffix.size(),'0')+suffix;
        auto value=document(); value["audience"]=device;
        budget.transport.modified(sign(value));
        expect(budget.refresh(device).freshSigned,"device scope failed before32 budget");
    }
    const auto count=budget.transport.etags.size();
    const auto denied=budget.refresh(Device);
    expect(!denied.available && denied.apiError==ClientApiError::InvalidRequest && budget.transport.etags.size()==count,
        "scope memory budget evicted old lease or fetched new untracked scope");
    expect(budget.load("00000000-0000-4000-8000-000000000000").freshSigned,"scope budget evicted original authority state");
    const auto invalid=budget.refresh("../../device");
    expect(invalid.apiError==ClientApiError::InvalidRequest && budget.transport.etags.size()==count,"unsafe audience reached cache/transport");
}
} // namespace

int main()
{
    const std::vector<std::pair<const char*,std::function<void()>>> tests{
        {"golden signed cache and protected floor restart",goldenCacheAndProtectedFloorRestart},
        {"this-call durable200 provenance and unconditional revalidation",modifiedProvenanceAndUnconditionalRevalidationArePerCall},
        {"first404 permits only informational legacy",firstUnavailableAllowsOnlyInformationalLegacy},
        {"accepted404 withdrawal clears only durableModified200",unavailableAfterSignedWithdrawsUntilModifiedDurableResponse},
        {"transport errors preserve validcache withoutfallback",transportErrorsDoNotTriggerFallbackAndCanRetainValidCache},
        {"bare304 and unsigned200 forbid fallback",bare304AndUnsigned200NeverAuthorizeLegacy},
        {"immutable metadata lease survives wallrollback",immutableMetadataDeadlineSurvivesClockRollback},
        {"Active inner lease under longouterTTL cannotrevive",activeInnerDeadlineCannotReviveThroughOuterLongTTL},
        {"Grace inner lease under longouterTTL cannotrevive",graceInnerDeadlineCannotReviveThroughOuterLongTTL},
        {"cache loss preservesfloor replay anddowngrade guard",cacheLossPreservesFloorAndRejectsReplayAndDowngrade},
        {"expired signed cache remains informational",expiredCacheRemainsAuthenticatedInformationalAndBlocksDowngrade},
        {"cachewrite latch survives404 and304",writeFailureLatchSurvives404And304UntilDurableModified200},
        {"failed throwing defaultpresence forbidsdowngrade",floorFailureExceptionAndDefaultCannotEnableFallback},
        {"floor recovery requires authenticated revalidation",floorFailureNeedsAuthenticatedRevalidationToRestoreAuthority},
        {"corruptcache protectedrecord forbidsfallback",corruptCacheAndProtectedRecordNeverFallback},
        {"tamper conflict and audience preserve ownvalue",tamperingConflictAndAudienceErrorsKeepOwnAuthority},
        {"semantic unknown and subscriptionlongTTL",semanticUnknownAndLongTTLDoNotCopyStatusAgeLimit},
        {"bodybound ETag size and exception safety",canonicalEtagBodyLimitAndTransportExceptionsAreSafe},
        {"accountroot and boundeddevicescope isolated",accountRootAndBoundedDeviceScopeStayIsolated},
    };
    std::size_t passed=0U;
    for (const auto& [name,test]:tests) {
        try { test(); ++passed; std::cout<<"[PASS] "<<name<<'\n'; }
        catch (const std::exception& error) { std::cerr<<"[FAIL] "<<name<<": "<<error.what()<<'\n'; }
    }
    std::cout<<passed<<'/'<<tests.size()<<" tests passed\n";
    return passed==tests.size()?0:1;
}
