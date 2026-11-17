#include "app/SignedClientMetadataRuntime.h"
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
#include <map>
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
constexpr std::string_view KeyId = "rfc8032-w1-c3-test";
// Public RFC8032 section 7.1 TEST1 vector; never production key material.
constexpr std::array<std::uint8_t,32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

template <typename Value>
std::string resourceDiagnostic(const ClientMetadataResourceSnapshot<Value>& resource)
{
    return " [trust=" + std::string(signedPolicyErrorCode(resource.trustError)) +
        ", api=" + std::to_string(static_cast<int>(resource.apiError)) +
        ", cache=" + std::to_string(static_cast<int>(resource.cacheError)) +
        ", available=" + std::to_string(resource.available) + ", fresh=" + std::to_string(resource.fresh) + "]";
}

Json fixture(const std::string_view name)
{
#ifdef DEVOUR_W1_FIXTURE_DIR
    const auto path = std::filesystem::path(DEVOUR_W1_FIXTURE_DIR) / name;
#else
    const auto path = std::filesystem::path(__FILE__).parent_path().parent_path() / "fixtures" / "w1" / name;
#endif
    std::ifstream input(path, std::ios::binary);
    expect(input.good(), "missing public fixture: " + path.string());
    return Json::parse(input);
}

Json sign(Json value)
{
    value.erase("signature");
    const auto payload = value.dump();
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, Seed.data(), Seed.size()), EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1,
        "test signing init failed");
    std::array<std::uint8_t,64> signature{};
    std::size_t count = signature.size();
    expect(EVP_DigestSign(context.get(), signature.data(), &count,
        reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1 && count == signature.size(),
        "test signing failed");
    std::string encoded(88U, '\0');
    expect(EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()), signature.data(),
        static_cast<int>(signature.size())) == 88, "test signature encoding failed");
    value["signature"] = {{"alg","ed25519"},{"canonicalization","devour-json-v1"},
        {"key_id",KeyId},{"value",std::move(encoded)}};
    return value;
}

std::filesystem::path temporaryPath(const QTemporaryDir& directory)
{
    expect(directory.isValid(), "unable to create fixture directory");
#ifdef _WIN32
    // Qt returns forward slashes. The Windows storage boundary deliberately
    // admits only canonical native paths, including for these isolated files.
    const auto path = std::filesystem::path(directory.path().toStdWString()).make_preferred();
#else
    const auto path = std::filesystem::path(directory.path().toStdString());
#endif
    expect(path.is_absolute() && path.root_name() != "W:" && path.root_name() != "w:", "unsafe test directory");
    return path;
}

class Clock final : public IWallClock {
public:
    std::chrono::system_clock::time_point time = std::chrono::sys_days(std::chrono::year{2026}/10/8) + 12h + 1min;
    std::chrono::system_clock::time_point now() const override { return time; }
};

// A persistent synthetic backend exercises the real floor codec/CAS decision
// through reconstructed objects. It is not a DPAPI/platform security substitute.
class FixtureFloorBackend final : public IManifestVersionRecordBackend {
public:
    explicit FixtureFloorBackend(std::filesystem::path directory) : directory_(std::move(directory)) {}
    ManifestVersionRecordBackendLoad load(const std::string_view key) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return {.error = row.error};
        return {.record = SecretBytes(row.record), .error = ManifestVersionRecordBackendError::None};
    }
    ManifestVersionRecordBackendError addIfAbsent(const std::string_view key,
        const std::span<const std::uint8_t> record, const std::span<const std::uint8_t> binding) override
    {
        const auto row = read(key);
        if (row.error == ManifestVersionRecordBackendError::None) return ManifestVersionRecordBackendError::Conflict;
        if (row.error != ManifestVersionRecordBackendError::NotFound) return ManifestVersionRecordBackendError::Failure;
        return write(key, record, binding);
    }
    ManifestVersionRecordBackendError replaceIfBindingMatches(const std::string_view key,
        const std::span<const std::uint8_t> record, const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return ManifestVersionRecordBackendError::Failure;
        if (!std::ranges::equal(row.binding, expectedBinding)) return ManifestVersionRecordBackendError::Conflict;
        return write(key, record, replacementBinding);
    }
    ManifestVersionRecordBackendError removeIfBindingMatches(const std::string_view key,
        const std::span<const std::uint8_t> binding) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return row.error;
        if (!std::ranges::equal(row.binding, binding)) return ManifestVersionRecordBackendError::Conflict;
        return storage::removeFile(path(key)) == storage::RemoveFileError::None
            ? ManifestVersionRecordBackendError::None : ManifestVersionRecordBackendError::Failure;
    }
    bool failLoads{false};
private:
    struct Row {
        std::vector<std::uint8_t> record, binding;
        ManifestVersionRecordBackendError error{ManifestVersionRecordBackendError::NotFound};
    };
    std::filesystem::path path(const std::string_view key) const
    { return directory_ / (std::string(key) + ".fixture-floor.json"); }
    Row read(const std::string_view key) const
    {
        if (failLoads) return {.error = ManifestVersionRecordBackendError::Failure};
        const auto loaded = storage::readFileBounded(path(key), 4096U);
        if (loaded.error == storage::BoundedReadError::NotFound) return {};
        if (!loaded.loaded()) return {.error = ManifestVersionRecordBackendError::Failure};
        try {
            const auto value = Json::parse(loaded.bytes.begin(), loaded.bytes.end());
            if (!value.is_object() || value.size() != 2U || !value.contains("record") || !value.contains("binding"))
                return {.error = ManifestVersionRecordBackendError::Failure};
            return {value["record"].get<std::vector<std::uint8_t>>(), value["binding"].get<std::vector<std::uint8_t>>(),
                ManifestVersionRecordBackendError::None};
        } catch (...) { return {.error = ManifestVersionRecordBackendError::Failure}; }
    }
    ManifestVersionRecordBackendError write(const std::string_view key, const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding)
    {
        const auto raw = Json{{"record",std::vector<std::uint8_t>(record.begin(),record.end())},
            {"binding",std::vector<std::uint8_t>(binding.begin(),binding.end())}}.dump();
        return storage::atomicWriteFile(path(key), std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(raw.data()),raw.size())) == storage::AtomicWriteError::None
            ? ManifestVersionRecordBackendError::None : ManifestVersionRecordBackendError::Failure;
    }
    std::filesystem::path directory_;
};

struct Request { ClientSignedResource resource; std::string etag, locale; };
class Transport final {
public:
    Transport()
    {
        modified(ClientSignedResource::Notices, fixture("notices-golden.json"));
        modified(ClientSignedResource::Status, fixture("status-golden.json"));
    }
    ClientApiResult<SignedResourceResponse> fetch(const ClientSignedResource resource,
        const std::string_view etag, const std::string_view locale)
    {
        requests.push_back({resource,std::string(etag),std::string(locale)});
        return responses.at(resource);
    }
    void modified(const ClientSignedResource resource, const Json& value)
    { responses[resource] = {.value = SignedResourceResponse{.available=true,.document=value.dump()}}; }
    void notModified(const ClientSignedResource resource)
    { responses[resource] = {.value = SignedResourceResponse{.available=true,.status=ProfileFetchStatus::NotModified}}; }
    void unavailable(const ClientSignedResource resource)
    { responses[resource] = {.value = SignedResourceResponse{}}; }
    void failure(const ClientSignedResource resource)
    { responses[resource] = {.error = ClientApiError::TransportFailure}; }
    std::map<ClientSignedResource, ClientApiResult<SignedResourceResponse>> responses;
    std::vector<Request> requests;
};

struct Context {
    QTemporaryDir temporary;
    std::filesystem::path root{temporaryPath(temporary)};
    Clock clock;
    std::chrono::steady_clock::time_point steady{100s};
    FixtureFloorBackend backend{root / "floor"};
    ManifestVersionAtomicStore store{backend};
    Transport transport;
    std::unique_ptr<SignedClientMetadataRuntime> runtime;
    Context() { runtime = makeRuntime(store); }
    std::unique_ptr<SignedClientMetadataRuntime> makeRuntime(IManifestVersionStore& floor)
    {
        return std::make_unique<SignedClientMetadataRuntime>(
            SignedClientMetadataConfiguration{.cacheDirectory=root / "metadata",
                .signingKeys={{std::string(KeyId),PublicKey}},.currentClientVersion={0,3,47}},
            floor, clock, [this](const auto resource,const auto etag,const auto locale) {
                return transport.fetch(resource,etag,locale);
            }, [this] { return steady; });
    }
    ClientMetadataSnapshot refresh(const std::string_view device = Device, const std::string_view locale = "ru")
    { return runtime->refresh(device,locale,{.currentAppVersion=SemanticVersion{0,3,47}},{"https://support.example.com"}); }
    ClientMetadataSnapshot load(const std::string_view device = Device, const std::string_view locale = "ru")
    { return runtime->loadCached(device,locale,{.currentAppVersion=SemanticVersion{0,3,47}}); }
    FileManifestCache noticesCache() const { return FileManifestCache(root / "metadata" / "notices",768U*1024U); }
    FileManifestCache statusCache() const { return FileManifestCache(root / "metadata" / "status",64U*1024U); }
};

void verifiedResourcesPersistAndConditionalRestart()
{
    Context context;
    const auto fresh = context.refresh();
    expect(fresh.notices.fresh && fresh.status.fresh && fresh.notices.value->version == 43U &&
        fresh.status.value->version == 44U, "signed fixtures did not acquire independent authority: notices" +
        resourceDiagnostic(fresh.notices) + ", status" + resourceDiagnostic(fresh.status));
    expect(fresh.notices.value->notices.size() == 2U && fresh.status.value->services.size() == 10U,
        "typed projection changed");
    const auto noticesId = *signedEnvelopeStateId("devour-notices",1U,Device,"ru");
    const auto statusId = *signedEnvelopeStateId("devour-status",1U,"devour");
    expect(context.store.recordPresence(noticesId) == VersionRecordPresence::Present &&
        context.store.recordPresence(statusId) == VersionRecordPresence::Present, "resource floors were not independent");
    context.runtime.reset();
    FixtureFloorBackend restartedBackend(context.root / "floor");
    ManifestVersionAtomicStore restartedStore(restartedBackend);
    context.runtime = context.makeRuntime(restartedStore);
    const auto cached = context.load();
    expect(cached.notices.fresh && cached.status.fresh && context.transport.requests.size() == 2U,
        "cache restart performed transport or lost signed state");
    context.transport.notModified(ClientSignedResource::Notices);
    context.transport.notModified(ClientSignedResource::Status);
    const auto conditional = context.refresh();
    expect(conditional.notices.fresh && conditional.status.fresh, "authenticated cached 304 failed");
    expect(context.transport.requests[2].etag == fixture("notices-golden-meta.json")["expected_etag"].get<std::string>() &&
        context.transport.requests[3].etag == fixture("status-golden-meta.json")["expected_etag"].get<std::string>(),
        "restart did not reconstruct canonical conditional hints");
    expect(context.transport.requests[2].locale == "ru" && context.transport.requests[3].locale.empty(),
        "locale leaked into public status namespace");
}

void immutableResponseDoesNotRestartMonotonicAuthority()
{
    Context context;
    const auto original = context.refresh();
    const auto noticesDeadline = original.notices.freshnessDeadline;
    const auto statusDeadline = original.status.freshnessDeadline;
    context.steady += 241s;
    context.clock.time -= 1min; // artificial fixture rollback; PC clock stays untouched.
    context.transport.notModified(ClientSignedResource::Notices);
    context.transport.notModified(ClientSignedResource::Status);
    auto expired = context.refresh();
    expect(!expired.notices.fresh && !expired.status.fresh && expired.notices.available && expired.status.available,
        "304 extended authority after monotonic expiry and synthetic wall rollback");
    expect(expired.notices.freshnessDeadline == noticesDeadline && expired.status.freshnessDeadline == statusDeadline,
        "304 reanchored immutable resource deadline");
    context.transport.modified(ClientSignedResource::Notices,fixture("notices-golden.json"));
    context.transport.modified(ClientSignedResource::Status,fixture("status-golden.json"));
    expired = context.refresh();
    expect(!expired.notices.fresh && !expired.status.fresh, "repeated 200 restarted immutable authority");
    const auto reloaded = context.load();
    expect(!reloaded.notices.fresh && !reloaded.status.fresh, "same-process cache reread restarted authority");
    auto renewed = fixture("notices-golden.json");
    renewed["version"] = 45U;
    renewed["issued_at"] = "2026-10-08T12:00:00Z";
    renewed["expires_at"] = "2026-10-08T12:05:00Z";
    context.transport.modified(ClientSignedResource::Notices,sign(renewed));
    const auto advanced = context.refresh();
    expect(advanced.notices.fresh && !advanced.status.fresh && advanced.notices.freshnessDeadline != noticesDeadline,
        "new authenticated revision could not acquire its own bounded authority");
}

void windowAndMeasurementAgeExpireIndependently()
{
    Context context;
    auto status = fixture("status-golden.json");
    status["as_of"] = "2026-10-08T11:58:00Z";
    context.transport.modified(ClientSignedResource::Status,sign(status));
    auto snapshot = context.refresh();
    expect(snapshot.notices.fresh && snapshot.status.fresh, "fresh measured status rejected");
    context.clock.time += 121s;
    context.steady += 121s;
    context.transport.failure(ClientSignedResource::Notices);
    context.transport.failure(ClientSignedResource::Status);
    snapshot = context.refresh();
    expect(snapshot.notices.fresh && !snapshot.status.fresh, "status measurement age did not expire independently");
    expect(snapshot.status.value->stateAt("entry","wireguard",context.clock.now()) == ServiceState::Unknown,
        "stale measurement retained UP state");
    expect(noticeVisible(*snapshot.notices.value,snapshot.notices.value->notices[1],snapshot.context,context.clock.now()),
        "global notice lost its independent window");
    context.clock.time += 2min;
    context.steady += 2min;
    snapshot = context.refresh();
    expect(!snapshot.notices.fresh && !snapshot.status.fresh, "outer envelope expiry retained fresh resource");
}

std::chrono::steady_clock::time_point rowEnd(const ClientMetadataSnapshot& snapshot,
    const std::string_view id, const std::uint64_t revision)
{
    const auto found = std::ranges::find_if(snapshot.noticeEndDeadlines,[&](const auto& row) {
        return row.audience == snapshot.audience && row.id == id && row.revision == revision;
    });
    expect(found != snapshot.noticeEndDeadlines.end(),"authenticated row missing absolute end deadline");
    return found->deadline;
}

void immutableNoticeRowEndSurvivesEnvelopeAndLocaleReplacement()
{
    Context context;
    auto notice = fixture("notices-golden.json");
    notice["notices"][1]["ends_at"] = "2026-10-08T12:02:00Z";
    context.transport.modified(ClientSignedResource::Notices,sign(notice));
    const auto original = context.refresh();
    const auto deadline = rowEnd(original,"fixture-information",2U);
    expect(deadline == context.steady + 1min,"row end was not captured at acceptance observation");
    context.steady += 61s;
    context.clock.time -= 1min;
    context.transport.notModified(ClientSignedResource::Notices);
    auto snapshot = context.refresh();
    expect(snapshot.notices.fresh && rowEnd(snapshot,"fixture-information",2U) == deadline && deadline < context.steady,
        "row revived through304/wall rollback before envelope expiry");
    expect(noticeVisible(*snapshot.notices.value,snapshot.notices.value->notices[1],snapshot.context,context.clock.now()),
        "fixture does not model wall-visible but monotonic-ended notice");
    context.transport.modified(ClientSignedResource::Notices,sign(notice));
    snapshot = context.refresh();
    expect(rowEnd(snapshot,"fixture-information",2U) == deadline,"same200 reanchored immutable row end");
    notice["locale"] = "en";
    notice["version"] = 1U;
    context.transport.modified(ClientSignedResource::Notices,sign(notice));
    snapshot = context.refresh(Device,"en");
    expect(snapshot.notices.fresh && rowEnd(snapshot,"fixture-information",2U) == deadline,
        "locale switch restarted same audience/id/revision row authority");
    notice["version"] = 2U;
    notice["notices"][1]["ends_at"] = "2026-10-08T12:04:00Z";
    context.transport.modified(ClientSignedResource::Notices,sign(notice));
    snapshot = context.refresh(Device,"en");
    expect(rowEnd(snapshot,"fixture-information",2U) == deadline,"outer version/new end revived same nested revision");
    notice["version"] = 3U;
    notice["notices"][1]["revision"] = 3U;
    context.transport.modified(ClientSignedResource::Notices,sign(notice));
    snapshot = context.refresh(Device,"en");
    expect(rowEnd(snapshot,"fixture-information",3U) > context.steady,
        "genuinely new signed row revision failed to acquire its own end window");
}

void rowBudgetKeepsExpiryTombstonesAndHidesUnknownRows()
{
    Context context;
    auto document = fixture("notices-golden.json");
    auto ended = document["notices"][1];
    ended["ends_at"] = "2026-10-08T12:02:00Z";
    document["notices"] = Json::array({ended});
    context.transport.modified(ClientSignedResource::Notices,sign(document));
    const auto original = context.refresh();
    const auto deadline = rowEnd(original,"fixture-information",2U);
    const auto templateRow = fixture("notices-golden.json")["notices"][1];
    // Fill the fixed4096-entry process budget with signed batches of64.
    for (std::uint64_t batch = 0U; batch < 64U; ++batch) {
        document["version"] = 44U + batch;
        document["notices"] = Json::array();
        for (std::uint64_t offset = 0U; offset < 64U; ++offset) {
            auto row = templateRow;
            row["id"] = "fixture-budget-" + std::to_string(batch*64U+offset);
            document["notices"].push_back(std::move(row));
        }
        context.transport.modified(ClientSignedResource::Notices,sign(document));
        expect(context.refresh().notices.fresh,"row budget changed envelope authority");
    }
    context.steady += 61s;
    context.clock.time -= 1min;
    auto unknown = templateRow;
    unknown["id"] = "fixture-new-after-budget";
    document["version"] = 108U;
    document["notices"] = Json::array({ended,unknown});
    context.transport.modified(ClientSignedResource::Notices,sign(document));
    const auto snapshot = context.refresh();
    expect(snapshot.notices.fresh && rowEnd(snapshot,"fixture-information",2U) == deadline && deadline < context.steady,
        "row budget evicted an expired tombstone and allowed rollback revival");
    expect(rowEnd(snapshot,"fixture-new-after-budget",2U) <= context.steady,
        "untracked row after memory budget acquired action/display authority");
}

void namespaceBudgetRejectsNewScopeWithoutEvictingExisting()
{
    Context context;
    for (std::uint64_t index = 0U; index < 32U; ++index) {
        const auto suffix = std::to_string(index);
        const auto device = "00000000-0000-4000-8000-" + std::string(12U-suffix.size(),'0') + suffix;
        auto document = fixture("notices-golden.json");
        document["audience"] = device;
        context.transport.modified(ClientSignedResource::Notices,sign(document));
        expect(context.refresh(device).notices.fresh,"valid device namespace failed before budget");
    }
    const auto count = context.transport.requests.size();
    const auto denied = context.refresh(Device);
    expect(!denied.notices.available && denied.notices.apiError == ClientApiError::InvalidRequest && denied.status.fresh &&
        context.transport.requests.size() == count+1U,"namespace budget evicted state or disabled public status");
    const auto retained = context.load("00000000-0000-4000-8000-000000000000");
    expect(retained.notices.fresh,"new namespace evicted existing immutable authority state");
}

void accountLocaleAndFloorScopesRemainIndependent()
{
    Context context;
    expect(context.refresh().notices.fresh,"initial notices failed");
    const auto foreignCache = context.load(OtherDevice,"ru");
    expect(!foreignCache.notices.available && foreignCache.status.fresh,"foreign account inherited device notices");
    auto english = fixture("notices-golden.json");
    english["locale"] = "en";
    english["version"] = 1U;
    context.transport.modified(ClientSignedResource::Notices,sign(english));
    const auto translated = context.refresh(Device,"en");
    expect(translated.notices.fresh && translated.notices.value->version == 1U && translated.notices.value->locale == "en",
        "another locale inherited unrelated version floor");
    const auto russian = context.load(Device,"ru");
    expect(russian.notices.fresh && russian.notices.value->version == 43U,"locale switch destroyed original namespace");
    auto foreign = english;
    foreign["audience"] = OtherDevice;
    foreign["version"] = 1U;
    context.transport.modified(ClientSignedResource::Notices,sign(foreign));
    const auto switched = context.refresh(OtherDevice,"en");
    expect(switched.notices.fresh && switched.notices.value->audience == OtherDevice,"account namespace not independent");
    const auto wrongAudience = context.refresh(Device,"en");
    expect(wrongAudience.notices.trustError == SignedPolicyError::WrongAudience &&
        wrongAudience.notices.value->audience == Device,"wrong-audience response replaced authenticated own notices");
}

void cacheLossCannotBypassFloorWithReplayOrBare304()
{
    Context context;
    expect(context.refresh().notices.fresh,"initial notices failed");
    const auto id = *signedEnvelopeStateId("devour-notices",1U,Device,"ru");
    expect(context.noticesCache().remove(id) == ManifestCacheError::None,"unable to remove only fixture cache");
    context.runtime = context.makeRuntime(context.store);
    auto missing = context.load();
    expect(!missing.notices.available && !missing.notices.fresh && missing.status.fresh &&
        context.store.recordPresence(id) == VersionRecordPresence::Present,"cache loss forgot protected resource floor");
    context.transport.notModified(ClientSignedResource::Notices);
    missing = context.refresh();
    expect(!missing.notices.fresh && missing.notices.apiError == ClientApiError::InvalidResponse,
        "bare 304 manufactured notices authority");
    auto replay = fixture("notices-golden.json");
    replay["version"] = 42U;
    context.transport.modified(ClientSignedResource::Notices,sign(replay));
    const auto rollback = context.refresh();
    expect(!rollback.notices.available && rollback.notices.trustError == SignedPolicyError::Rollback,
        "cache deletion enabled old signed replay");
    context.transport.modified(ClientSignedResource::Notices,fixture("notices-golden.json"));
    expect(context.refresh().notices.fresh,"exact authenticated current revision could not recover missing cache");
}

void cacheWriteFailureLatchesThroughTransportAnd404()
{
    Context context;
    // A fixture regular file prevents creating only its notices subdirectory.
    std::filesystem::create_directory(context.root / "metadata");
    std::ofstream blocker(context.root / "metadata" / "notices",std::ios::binary);
    blocker << "fixture directory blocker";
    blocker.close();
    auto failed = context.refresh();
    expect(failed.notices.available && !failed.notices.fresh && failed.status.fresh &&
        failed.notices.cacheError != ManifestCacheError::None,"cache durability failure acquired fresh notices authority");
    const auto error = failed.notices.cacheError;
    context.transport.failure(ClientSignedResource::Notices);
    failed = context.refresh();
    expect(!failed.notices.fresh && failed.notices.cacheError == error,"transport failure cleared cache failure latch");
    context.transport.unavailable(ClientSignedResource::Notices);
    failed = context.refresh();
    expect(failed.notices.empty && failed.notices.fresh && !failed.notices.available &&
        !failed.notices.value && failed.notices.cacheError == error,
        "authoritative empty publication erased prior document cache failure evidence or retained display authority");
    expect(std::filesystem::remove(context.root / "metadata" / "notices"),"unable to remove exact fixture blocker");
    context.steady += 30min;
    auto renewed = fixture("notices-golden.json");
    renewed["version"] = 44U;
    context.transport.modified(ClientSignedResource::Notices,sign(renewed));
    const auto recovered = context.refresh();
    expect(recovered.notices.fresh && !recovered.notices.empty && recovered.notices.cacheError == ManifestCacheError::None,
        "successful durable store failed to clear cache failure latch");
}

void authoritativeAbsenceUsesThirtyMinuteMonotonicCache()
{
    Context context;
    context.transport.unavailable(ClientSignedResource::Notices);
    context.transport.unavailable(ClientSignedResource::Status);
    const auto empty = context.refresh();
    expect(empty.notices.empty && empty.status.empty && empty.notices.fresh && empty.status.fresh &&
        !empty.notices.available && !empty.status.available && !empty.notices.value && !empty.status.value,
        "successful404 was not a healthy empty publication");
    expect(empty.notices.freshnessDeadline == context.steady + 30min &&
        empty.status.freshnessDeadline == context.steady + 30min && context.transport.requests.size() == 2U,
        "empty publication did not acquire exactly thirty minutes of monotonic freshness");
    context.steady += 30min - 1s;
    context.clock.time += 3h;
    context.transport.failure(ClientSignedResource::Notices);
    context.transport.failure(ClientSignedResource::Status);
    const auto retained = context.refresh();
    expect(retained.notices.empty && retained.status.empty && retained.notices.fresh && retained.status.fresh &&
        retained.notices.freshnessDeadline == empty.notices.freshnessDeadline && context.transport.requests.size() == 2U,
        "cached404 refetched before thirty minutes or used wall time to expire authority");
    expect(context.load().notices.empty && context.transport.requests.size() == 2U,
        "cache-only read forgot authoritative empty publication");
    context.steady += 1s;
    const auto failed = context.refresh();
    expect(failed.notices.empty && failed.status.empty && !failed.notices.fresh && !failed.status.fresh &&
        failed.notices.apiError == ClientApiError::TransportFailure && context.transport.requests.size() == 4U,
        "expired404 cache masked a real transport failure");
    context.steady += 30s;
    (void)context.refresh();
    expect(context.transport.requests.size() == 6U,"real transport failure was cached as an empty publication");
}

void authoritativeRemovalKeepsTrustAndDoesNotRevivePriorDocument()
{
    Context context;
    const auto original = context.refresh();
    expect(original.notices.fresh,"initial publication failed before removal: notices" + resourceDiagnostic(original.notices));
    const auto originalDeadline = original.notices.freshnessDeadline;
    const auto id = *signedEnvelopeStateId("devour-notices",1U,Device,"ru");
    context.transport.unavailable(ClientSignedResource::Notices);
    const auto removed = context.refresh();
    expect(removed.notices.empty && removed.notices.fresh && !removed.notices.available && !removed.notices.value &&
        context.store.recordPresence(id) == VersionRecordPresence::Present,
        "404 kept removed notices visible or discarded the authenticated version floor");
    const auto cached = context.load();
    expect(cached.notices.empty && !cached.notices.available && !cached.notices.value,
        "cache-only read revived a removed signed publication");
    context.steady += 30min;
    context.transport.failure(ClientSignedResource::Notices);
    const auto failed = context.refresh();
    expect(failed.notices.empty && !failed.notices.fresh && !failed.notices.available && !failed.notices.value &&
        failed.notices.apiError == ClientApiError::TransportFailure,
        "failure after404 expiry revived stale prior document authority");
    auto unsignedChange = fixture("notices-golden.json");
    unsignedChange["version"] = 45U;
    context.transport.modified(ClientSignedResource::Notices,unsignedChange);
    const auto tampered = context.refresh();
    expect(tampered.notices.empty && !tampered.notices.available &&
        tampered.notices.trustError == SignedPolicyError::BadSignature,
        "post404 publication bypassed signed-document validation");
    auto replay = fixture("notices-golden.json");
    replay["version"] = 42U;
    context.transport.modified(ClientSignedResource::Notices,sign(replay));
    const auto rollback = context.refresh();
    expect(rollback.notices.empty && !rollback.notices.available && rollback.notices.trustError == SignedPolicyError::Rollback,
        "404 erased the protected floor and enabled signed replay");
    context.transport.notModified(ClientSignedResource::Notices);
    const auto sameRevision = context.refresh();
    expect(!sameRevision.notices.empty && sameRevision.notices.available && !sameRevision.notices.fresh &&
        sameRevision.notices.freshnessDeadline == originalDeadline,
        "post404304 restarted an immutable signed revision's monotonic lifetime");
    auto renewed = fixture("notices-golden.json");
    renewed["version"] = 45U;
    context.transport.modified(ClientSignedResource::Notices,sign(renewed));
    const auto published = context.refresh();
    expect(!published.notices.empty && published.notices.fresh && published.notices.available &&
        published.notices.value->version == 45U,
        "new signed publication could not replace an expired authoritative empty state");
}

void corruptCacheAndUnavailableFloorFailClosed()
{
    Context context;
    expect(context.refresh().notices.fresh,"initial notices failed");
    const auto id = *signedEnvelopeStateId("devour-notices",1U,Device,"ru");
    expect(context.noticesCache().store(id,"{\"not-signed\":true}") == ManifestCacheError::None,"fixture corruption failed");
    context.runtime = context.makeRuntime(context.store);
    const auto corrupted = context.load();
    expect(!corrupted.notices.available && !corrupted.notices.fresh && corrupted.status.fresh &&
        corrupted.notices.trustError != SignedPolicyError::None,"corrupt cache acquired authority or disabled independent status");
    expect(context.noticesCache().remove(id) == ManifestCacheError::None,"fixture cache remove failed");
    context.backend.failLoads = true;
    context.runtime = context.makeRuntime(context.store);
    const auto failedFloor = context.load();
    expect(!failedFloor.notices.fresh && failedFloor.notices.trustError == SignedPolicyError::VersionStoreFailure,
        "unreadable protected floor was treated as absent");
}

void largeNoticesAndSeparateStatusLimit()
{
    Context context;
    const auto large = fixture("notices-large-golden.json");
    expect(large.dump().size() > 64U*1024U && large.dump().size() < 768U*1024U,"large public fixture size changed");
    context.transport.modified(ClientSignedResource::Notices,large);
    auto snapshot = context.refresh();
    expect(snapshot.notices.fresh && snapshot.status.fresh,"server-projected notices beyond64KiB rejected");
    context.runtime = context.makeRuntime(context.store);
    expect(context.load().notices.fresh,"large notices lost on file-cache restart");
    context.transport.responses[ClientSignedResource::Status] = {.value=SignedResourceResponse{
        .available=true,.document=std::string(64U*1024U,' ')+fixture("status-golden.json").dump()}};
    snapshot = context.refresh();
    expect(snapshot.status.trustError == SignedPolicyError::DocumentTooLarge && snapshot.notices.fresh,
        "status inherited enlarged notices bound");
}

void resourceErrorsAndInvalidIdentityAreIndependent()
{
    Context context;
    context.transport.failure(ClientSignedResource::Notices);
    auto snapshot = context.refresh();
    expect(!snapshot.notices.available && snapshot.notices.apiError == ClientApiError::TransportFailure && snapshot.status.fresh,
        "notices transport failure disabled status");
    context.transport.modified(ClientSignedResource::Notices,fixture("notices-golden.json"));
    auto bad = fixture("status-golden.json");
    bad["services"][0]["state"] = "DOWN";
    context.transport.modified(ClientSignedResource::Status,bad);
    snapshot = context.refresh();
    expect(snapshot.notices.fresh && snapshot.status.trustError == SignedPolicyError::BadSignature,
        "unsigned status change acquired authority or disabled notices");
    const auto requestCount = context.transport.requests.size();
    const auto invalid = context.refresh("not-a-device","ru");
    const auto locale = context.refresh(Device,"../../ru");
    expect(invalid.notices.apiError == ClientApiError::InvalidRequest && locale.notices.apiError == ClientApiError::InvalidRequest &&
        context.transport.requests.size() == requestCount,"invalid namespace reached transport/cache");
}

} // namespace

int main()
{
    const std::vector<std::pair<const char*,std::function<void()>>> tests{
        {"verified resources and persistent floor/cache restart",verifiedResourcesPersistAndConditionalRestart},
        {"immutable 200/304/cache deadline does not restart authority",immutableResponseDoesNotRestartMonotonicAuthority},
        {"notice window and status measurement age expire independently",windowAndMeasurementAgeExpireIndependently},
        {"immutable row end survives rollback envelope andlocale replacement",immutableNoticeRowEndSurvivesEnvelopeAndLocaleReplacement},
        {"row budget retains tombstones and hides new keys",rowBudgetKeepsExpiryTombstonesAndHidesUnknownRows},
        {"namespace budget preserves prior scope and public status",namespaceBudgetRejectsNewScopeWithoutEvictingExisting},
        {"account locale and floor scopes stay independent",accountLocaleAndFloorScopesRemainIndependent},
        {"cache loss rejects replay and bare304",cacheLossCannotBypassFloorWithReplayOrBare304},
        {"cache write failure survives transport and404",cacheWriteFailureLatchesThroughTransportAnd404},
        {"authoritative404 caches empty publication for thirty monotonic minutes",authoritativeAbsenceUsesThirtyMinuteMonotonicCache},
        {"authoritative removal retains signed trust and immutable deadlines",authoritativeRemovalKeepsTrustAndDoesNotRevivePriorDocument},
        {"corrupt cache and unavailable floor fail closed",corruptCacheAndUnavailableFloorFailClosed},
        {"large notices retain separate status64KiB limit",largeNoticesAndSeparateStatusLimit},
        {"resource errors and invalid namespace independent",resourceErrorsAndInvalidIdentityAreIndependent},
    };
    std::size_t passed = 0U;
    for (const auto& [name,test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
