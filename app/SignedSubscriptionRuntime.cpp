#include "app/SignedSubscriptionRuntime.h"

#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <stdexcept>
#include <utility>

namespace devour::app {
namespace {
constexpr std::size_t MaximumDocumentBytes = 64U * 1024U;
constexpr std::size_t MaximumDeviceScopes = 32U;

[[nodiscard]] std::chrono::steady_clock::time_point processDeadline(
    const std::chrono::system_clock::time_point end,
    const std::chrono::system_clock::time_point wallNow,
    const std::chrono::steady_clock::time_point steadyNow)
{
    if (end <= wallNow) return steadyNow;
    const auto endSeconds = std::chrono::floor<std::chrono::seconds>(end);
    const auto nowSeconds = std::chrono::floor<std::chrono::seconds>(wallNow);
    const auto seconds = endSeconds.time_since_epoch().count() - nowSeconds.time_since_epoch().count();
    const auto available = steadyNow > std::chrono::steady_clock::time_point{}
        ? std::chrono::steady_clock::time_point::max() - steadyNow
        : std::chrono::steady_clock::duration::max();
    if (seconds > std::chrono::duration_cast<std::chrono::seconds>(available).count()) return steadyNow + available;
    const auto whole = std::chrono::duration_cast<std::chrono::steady_clock::duration>(std::chrono::seconds(seconds));
    const auto fraction = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
        (end - endSeconds) - (wallNow - nowSeconds));
    if (fraction > std::chrono::steady_clock::duration::zero() && fraction > available - whole) return steadyNow + available;
    return steadyNow + whole + fraction;
}

[[nodiscard]] std::string documentEtag(const std::string& document)
{
    try {
        // Schema2 has ASCII field values (titles are base64). Spell out the
        // canonical compact ASCII form so a JSON library default is inert.
        const auto digest = profile::sha256(nlohmann::json::parse(document).dump(-1,' ',true));
        if (!digest) return {};
        constexpr std::string_view digits = "0123456789abcdef";
        std::string result{"\""};
        for (const auto byte : *digest) { result += digits[byte >> 4U]; result += digits[byte & 15U]; }
        result += '"';
        return result;
    } catch (...) { return {}; }
}

struct ResourceState {
    std::optional<client::SignedSubscriptionSnapshot> value;
    std::optional<client::SubscriptionStatus> legacy;
    std::string document, etag;
    bool loaded{false};
    bool signedObserved{false};
    bool cacheAuthenticated{false};
    bool cacheWriteFailed{false};
    bool fallbackInhibited{false};
    bool floorIntegrityFailed{false};
    bool capabilityUnavailable{false};
    profile::VersionRecordPresence presence{profile::VersionRecordPresence::Failure};
    client::ClientApiError apiError{client::ClientApiError::None};
    client::ClientApiError legacyApiError{client::ClientApiError::None};
    client::SignedPolicyError trustError{client::SignedPolicyError::None};
    profile::ManifestCacheError cacheError{profile::ManifestCacheError::NotFound};
    std::optional<std::chrono::steady_clock::time_point> freshnessDeadline, actionableDeadline;
};
} // namespace

class SignedSubscriptionRuntime::Impl final {
public:
    Impl(SignedSubscriptionConfiguration configuration, profile::IManifestVersionStore& versionStore,
        const profile::IWallClock& wallClock, SubscriptionSignedFetch signedFetch,
        SubscriptionLegacyFetch legacyFetch, SubscriptionSteadyClock steadyClock)
        : configuration_(std::move(configuration)), versionStore_(versionStore), wallClock_(wallClock),
          signedFetch_(std::move(signedFetch)), legacyFetch_(std::move(legacyFetch)),
          steadyClock_(steadyClock ? std::move(steadyClock) : SubscriptionSteadyClock{[] { return std::chrono::steady_clock::now(); }}),
          cache_(configuration_.cacheDirectory,configuration_.maximumDocumentBytes,configuration_.storageMutationAdmission)
    {
        if (!signedFetch_ || !legacyFetch_ || configuration_.maximumDocumentBytes == 0U ||
            configuration_.maximumDocumentBytes > MaximumDocumentBytes)
            throw std::invalid_argument("invalid signed subscription configuration");
    }

    [[nodiscard]] ClientSubscriptionResourceSnapshot run(const bool refresh, const std::string_view device,
        const bool forceUnconditional=false)
    {
        if (!profile::storage::isCanonicalUuid(device))
            return {.audience=std::string(device),.apiError=client::ClientApiError::InvalidRequest};
        const auto id = client::signedEnvelopeStateId("devour-subscription",2U,device);
        if (!id) return {.audience=std::string(device),.trustError=client::SignedPolicyError::InvalidShape};
        auto found = states_.find(*id);
        if (found == states_.end()) {
            if (states_.size() >= MaximumDeviceScopes)
                return {.audience=std::string(device),.apiError=client::ClientApiError::InvalidRequest};
            found = states_.try_emplace(*id).first;
        }
        auto& state = found->second;
        client::SignedPolicyTrustService trust({.maxDocumentBytes=configuration_.maximumDocumentBytes,
            .currentClientVersion=configuration_.currentClientVersion,.deviceId=std::string(device)},
            configuration_.signingKeys,versionStore_,wallClock_);
        client::ClientSubscriptionTrustService subscriptionTrust(trust,{.expectedDeviceId=std::string(device)});
        if (!refresh || !state.loaded) load(state,*id,subscriptionTrust);
        else readPresence(state,*id);
        const bool durableModifiedResponse = refresh && fetch(state,*id,subscriptionTrust,forceUnconditional);
        return describe(state,device,durableModifiedResponse);
    }

private:
    void readPresence(ResourceState& state, const std::string& id)
    {
        state.presence = profile::VersionRecordPresence::Failure;
        try { state.presence = versionStore_.recordPresence(id); } catch (...) { }
        if (state.presence != profile::VersionRecordPresence::Absent) state.legacy.reset();
        if (state.presence == profile::VersionRecordPresence::Present) state.signedObserved = true;
        if (state.presence == profile::VersionRecordPresence::Failure) {
            state.trustError = client::SignedPolicyError::VersionStoreFailure;
            state.fallbackInhibited = true;
            state.floorIntegrityFailed = true;
        }
    }

    void confirmAcceptedFloor(ResourceState& state, const std::string& id)
    {
        readPresence(state,id);
        state.floorIntegrityFailed = state.presence != profile::VersionRecordPresence::Present;
        if (state.floorIntegrityFailed) state.trustError = client::SignedPolicyError::VersionStoreFailure;
    }

    void remember(ResourceState& state, client::SignedSubscriptionSnapshot value, const std::string& document)
    {
        if (!state.value || state.value->version != value.version) {
            const auto wallNow = wallClock_.now();
            const auto steadyNow = steadyClock_();
            state.freshnessDeadline = processDeadline(value.metadataExpiresAt,wallNow,steadyNow);
            const auto actionEnd = client::subscriptionActionExpiresAt(value);
            state.actionableDeadline = actionEnd
                ? std::optional(processDeadline(*actionEnd,wallNow,steadyNow)) : std::nullopt;
        }
        state.value = std::move(value);
        state.document = document;
        state.signedObserved = true;
        state.legacy.reset();
    }

    void load(ResourceState& state, const std::string& id, client::ClientSubscriptionTrustService& trust)
    {
        state.loaded = true;
        readPresence(state,id);
        const auto loaded = cache_.load(id);
        if (!loaded.loaded()) {
            if (!state.cacheWriteFailed) state.cacheError = loaded.error;
            state.cacheAuthenticated = false;
            if (loaded.error != profile::ManifestCacheError::NotFound) state.fallbackInhibited = true;
            return;
        }
        if (!state.cacheWriteFailed) state.cacheError = profile::ManifestCacheError::None;
        const auto accepted = trust.acceptCachedSubscription(loaded.document);
        state.trustError = accepted.error;
        if (!accepted.authenticated()) {
            state.cacheAuthenticated = false;
            state.fallbackInhibited = true;
            return;
        }
        remember(state,*accepted.snapshot,loaded.document);
        state.etag = documentEtag(loaded.document);
        confirmAcceptedFloor(state,id);
        if (!state.cacheWriteFailed) {
            state.cacheError = profile::ManifestCacheError::None;
            state.cacheAuthenticated = true;
        }
        // Neither cache reads nor304 can clear an operator's explicit404.
    }

    [[nodiscard]] static bool legacyAllowed(const ResourceState& state) noexcept
    {
        return !state.signedObserved && !state.value && !state.fallbackInhibited &&
            state.presence == profile::VersionRecordPresence::Absent &&
            state.cacheError == profile::ManifestCacheError::NotFound;
    }

    void fetchLegacy(ResourceState& state)
    {
        client::ClientApiResult<client::SubscriptionStatus> response;
        try { response = legacyFetch_(); } catch (...) { response.error = client::ClientApiError::TransportFailure; }
        state.legacyApiError = response.error;
        if (!response.succeeded()) return;
        if (response.value->available) state.legacy = std::move(*response.value);
        else state.legacy.reset();
    }

    [[nodiscard]] bool fetch(ResourceState& state, const std::string& id, client::ClientSubscriptionTrustService& trust,
        const bool forceUnconditional)
    {
        client::ClientApiResult<client::SignedResourceResponse> response;
        try { response = signedFetch_(forceUnconditional || state.capabilityUnavailable
            ? std::string_view{} : std::string_view(state.etag)); }
        catch (...) { response.error = client::ClientApiError::TransportFailure; }
        state.apiError = response.error;
        if (!response.succeeded()) return false;
        if (!response.value->available) {
            if (state.signedObserved || state.presence != profile::VersionRecordPresence::Absent)
                state.capabilityUnavailable = true;
            if (legacyAllowed(state)) fetchLegacy(state);
            return false;
        }
        const bool modified = response.value->status == client::ProfileFetchStatus::Modified;
        if (!modified && response.value->status != client::ProfileFetchStatus::NotModified) {
            state.apiError = client::ClientApiError::InvalidResponse;
            state.fallbackInhibited = true;
            return false;
        }
        if (!modified && (!state.cacheAuthenticated || state.cacheError != profile::ManifestCacheError::None || state.document.empty())) {
            state.apiError = client::ClientApiError::InvalidResponse;
            state.fallbackInhibited = true;
            return false;
        }
        const auto& document = modified ? response.value->document : state.document;
        if (document.empty()) {
            state.apiError = client::ClientApiError::InvalidResponse;
            state.fallbackInhibited = true;
            return false;
        }
        const auto accepted = trust.acceptSubscription(document);
        state.trustError = accepted.error;
        if (!accepted.accepted()) {
            state.fallbackInhibited = true;
            return false;
        }
        const auto cacheError = cache_.store(id,document);
        remember(state,*accepted.snapshot,document);
        confirmAcceptedFloor(state,id);
        state.cacheError = cacheError;
        state.cacheWriteFailed = cacheError != profile::ManifestCacheError::None;
        state.cacheAuthenticated = !state.cacheWriteFailed;
        // Reconstruct the hint from authenticated canonical bytes. A header
        // never supplies a document version, lease or alternate body binding.
        state.etag = documentEtag(document);
        const bool durableModifiedResponse = modified && !state.cacheWriteFailed && !state.floorIntegrityFailed &&
            state.presence == profile::VersionRecordPresence::Present && state.trustError == client::SignedPolicyError::None;
        if (durableModifiedResponse)
            state.capabilityUnavailable = false;
        return durableModifiedResponse;
    }

    [[nodiscard]] ClientSubscriptionResourceSnapshot describe(const ResourceState& state, const std::string_view device,
        const bool durableModifiedResponse) const
    {
        const bool fresh = state.value && state.cacheAuthenticated && !state.cacheWriteFailed && !state.floorIntegrityFailed &&
            state.cacheError == profile::ManifestCacheError::None && !state.capabilityUnavailable &&
            state.presence == profile::VersionRecordPresence::Present &&
            state.freshnessDeadline && steadyClock_() < *state.freshnessDeadline &&
            state.actionableDeadline && steadyClock_() < *state.actionableDeadline && state.value->dataFreshAt(wallClock_.now());
        const bool legacy = !state.value && state.legacy && !state.signedObserved && state.presence == profile::VersionRecordPresence::Absent;
        return {.signedValue=state.value,.legacyValue=legacy ? state.legacy : std::nullopt,
            .provenance=state.value ? SubscriptionProvenance::SignedSchema2 : legacy
                ? SubscriptionProvenance::LegacyInformational : SubscriptionProvenance::Unavailable,
            .audience=std::string(device),.available=state.value.has_value() || legacy,
            .authenticated=state.value.has_value(),.freshSigned=fresh,.capabilityUnavailable=state.capabilityUnavailable,
            .durableModifiedResponse=durableModifiedResponse,
            .legacyFallbackBlocked=!legacyAllowed(state),.signedFloorPresence=state.presence,
            .freshnessDeadline=state.freshnessDeadline,.actionableDeadline=state.actionableDeadline,
            .apiError=state.apiError,.legacyApiError=state.legacyApiError,.trustError=state.trustError,.cacheError=state.cacheError};
    }

    SignedSubscriptionConfiguration configuration_;
    profile::IManifestVersionStore& versionStore_;
    const profile::IWallClock& wallClock_;
    SubscriptionSignedFetch signedFetch_;
    SubscriptionLegacyFetch legacyFetch_;
    SubscriptionSteadyClock steadyClock_;
    profile::FileManifestCache cache_;
    std::map<std::string,ResourceState> states_;
};

SignedSubscriptionRuntime::SignedSubscriptionRuntime(SignedSubscriptionConfiguration configuration,
    profile::IManifestVersionStore& versionStore, const profile::IWallClock& wallClock,
    SubscriptionSignedFetch signedFetch, SubscriptionLegacyFetch legacyFetch, SubscriptionSteadyClock steadyClock)
    : impl_(std::make_unique<Impl>(std::move(configuration),versionStore,wallClock,std::move(signedFetch),
        std::move(legacyFetch),std::move(steadyClock))) {}
SignedSubscriptionRuntime::~SignedSubscriptionRuntime() = default;
ClientSubscriptionResourceSnapshot SignedSubscriptionRuntime::loadCached(const std::string_view device)
{ return impl_->run(false,device); }
ClientSubscriptionResourceSnapshot SignedSubscriptionRuntime::refresh(const std::string_view device,const bool forceUnconditional)
{ return impl_->run(true,device,forceUnconditional); }
} // namespace devour::app
