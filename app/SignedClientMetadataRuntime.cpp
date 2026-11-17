#include "app/SignedClientMetadataRuntime.h"

#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <stdexcept>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace devour::app {
namespace {

constexpr std::size_t MaximumStatusDocumentBytes = 64U * 1024U;
constexpr std::size_t MaximumRememberedNoticeRows = 4096U;
constexpr std::size_t MaximumNoticeNamespaces = 32U;
constexpr auto EmptyPublicationLifetime = std::chrono::minutes{30};

[[nodiscard]] std::chrono::steady_clock::time_point processDeadline(
    const std::chrono::system_clock::time_point end,
    const std::chrono::system_clock::time_point wallNow,
    const std::chrono::steady_clock::time_point steadyNow)
{
    if (end <= wallNow) return steadyNow;
    // Subtract whole seconds first: native-clock endpoints may be farther
    // apart than one native tick duration can represent.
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

template <typename Value>
struct ResourceState {
    std::optional<Value> value;
    std::string document;
    std::string etag;
    bool loaded{false};
    bool cacheAuthenticated{false};
    client::ClientApiError apiError{client::ClientApiError::None};
    client::SignedPolicyError trustError{client::SignedPolicyError::None};
    profile::ManifestCacheError cacheError{profile::ManifestCacheError::None};
    std::optional<std::chrono::steady_clock::time_point> deadline;
    // Keep signed bytes/floors and their immutable deadline separate from an
    // authoritative absence. A later failure must never revive a removed
    // publication or erase prior verification/cache failure evidence.
    std::optional<std::chrono::steady_clock::time_point> emptyDeadline;
};

[[nodiscard]] std::string documentEtag(const std::string& document)
{
    try {
        // Called only after strict signed-envelope validation. This is a
        // conditional transport hint bound to these bytes, never authority.
        const auto digest = profile::sha256(nlohmann::json::parse(document).dump());
        if (!digest) return {};
        constexpr std::string_view digits = "0123456789abcdef";
        std::string result{"\""};
        for (const auto byte : *digest) {
            result += digits[byte >> 4U];
            result += digits[byte & 15U];
        }
        result += '"';
        return result;
    } catch (...) { return {}; }
}

[[nodiscard]] bool validLocale(const std::string_view locale) noexcept
{
    return locale == "ru" || locale == "en" || locale == "zh" || locale == "fr" || locale == "de";
}

} // namespace

class SignedClientMetadataRuntime::Impl final {
public:
    Impl(SignedClientMetadataConfiguration configuration,
        profile::IManifestVersionStore& versionStore, const profile::IWallClock& wallClock,
        ClientMetadataFetch fetch, ClientMetadataSteadyClock steadyClock)
        : configuration_(std::move(configuration)), versionStore_(versionStore), wallClock_(wallClock),
          fetch_(std::move(fetch)), steadyClock_(steadyClock ? std::move(steadyClock)
              : ClientMetadataSteadyClock{[] { return std::chrono::steady_clock::now(); }}),
          noticesCache_(configuration_.cacheDirectory / "notices", configuration_.maximumDocumentBytes,
              configuration_.storageMutationAdmission),
          statusCache_(configuration_.cacheDirectory / "status", MaximumStatusDocumentBytes,
              configuration_.storageMutationAdmission)
    {
        if (!fetch_ || configuration_.maximumDocumentBytes == 0U ||
            configuration_.maximumDocumentBytes > 768U * 1024U ||
            configuration_.maximumStatusAge <= std::chrono::seconds::zero() ||
            configuration_.maximumStatusAge > std::chrono::seconds(300)) {
            throw std::invalid_argument("invalid signed metadata configuration");
        }
    }

    [[nodiscard]] ClientMetadataSnapshot run(const bool refresh, const std::string_view device,
        const std::string_view locale, client::NoticeContext context, std::vector<std::string> origins)
    {
        ClientMetadataSnapshot snapshot{.context = std::move(context), .audience = std::string(device), .locale = std::string(locale)};
        if (!profile::storage::isCanonicalUuid(device) || !validLocale(locale)) {
            snapshot.notices.apiError = client::ClientApiError::InvalidRequest;
            snapshot.status.apiError = client::ClientApiError::InvalidRequest;
            return snapshot;
        }
        client::SignedPolicyTrustService trust(
            client::SignedPolicyTrustPolicy{.maxDocumentBytes = configuration_.maximumDocumentBytes,
                .currentClientVersion = configuration_.currentClientVersion, .deviceId = std::string(device)},
            configuration_.signingKeys, versionStore_, wallClock_);
        client::ClientNoticesStatusTrustService metadataTrust(trust,
            {.expectedDeviceId = std::string(device), .locale = std::string(locale),
                .localActionOrigins = std::unordered_set<std::string>(origins.begin(), origins.end()),
                .maxStatusAge = configuration_.maximumStatusAge});
        const auto noticesId = client::signedEnvelopeStateId("devour-notices", 1U, device, locale);
        const auto statusId = client::signedEnvelopeStateId("devour-status", 1U, "devour");
        if (!noticesId || !statusId) {
            snapshot.notices.trustError = client::SignedPolicyError::InvalidShape;
            snapshot.status.trustError = client::SignedPolicyError::InvalidShape;
            return snapshot;
        }
        auto found = noticesStates_.find(*noticesId);
        if (found == noticesStates_.end() && noticesStates_.size() < MaximumNoticeNamespaces)
            found = noticesStates_.try_emplace(*noticesId).first;
        auto* notices = found == noticesStates_.end() ? nullptr : &found->second;
        if (!notices) snapshot.notices.apiError = client::ClientApiError::InvalidRequest;
        if (notices && (!refresh || !notices->loaded)) {
            load(*notices, noticesCache_, *noticesId,
                [&](const auto& bytes) { return metadataTrust.acceptCachedNotices(bytes); });
        }
        if (!refresh || !status_.loaded) {
            load(status_, statusCache_, *statusId,
                [&](const auto& bytes) { return metadataTrust.acceptCachedStatus(bytes); });
        }
        if (refresh) {
            if (notices) fetch(*notices, noticesCache_, *noticesId, client::ClientSignedResource::Notices, locale,
                [&](const auto& bytes) { return metadataTrust.acceptNotices(bytes); });
            fetch(status_, statusCache_, *statusId, client::ClientSignedResource::Status, {},
                [&](const auto& bytes) { return metadataTrust.acceptStatus(bytes); });
        }
        if (notices) snapshot.notices = describe(*notices);
        snapshot.status = describe(status_);
        if (notices && notices->value) {
            for (const auto& notice : notices->value->notices) {
                const auto row = noticeRowEnds_.find({notices->value->audience,notice.id,notice.revision});
                snapshot.noticeEndDeadlines.push_back({.audience=notices->value->audience,.id=notice.id,
                    .revision=notice.revision,
                    .deadline=row == noticeRowEnds_.end() ? steadyClock_() : row->second});
            }
        }
        return snapshot;
    }

private:
    [[nodiscard]] std::chrono::system_clock::time_point deadlineFor(const client::NoticeSnapshot& value) const
    { return value.expiresAt; }

    [[nodiscard]] std::chrono::system_clock::time_point deadlineFor(const client::StatusSnapshot& value) const
    {
        if (value.asOf > std::chrono::system_clock::time_point::max() - configuration_.maximumStatusAge)
            return value.expiresAt;
        return (std::min)(value.expiresAt, value.asOf + configuration_.maximumStatusAge);
    }

    [[nodiscard]] bool freshAt(const client::NoticeSnapshot& value) const
    { return value.freshAt(wallClock_.now()); }

    [[nodiscard]] bool freshAt(const client::StatusSnapshot& value) const
    { return value.freshAt(wallClock_.now(), configuration_.maximumStatusAge); }

    template <typename Value>
    void remember(ResourceState<Value>& state, Value value, const std::string& document)
    {
        const auto wallNow = wallClock_.now();
        const auto steadyNow = steadyClock_();
        // A status locale switch or repeated 200/304 must not extend one
        // immutable revision's lifetime while wall time moves backwards.
        if (!state.value || state.value->version != value.version) {
            state.deadline = processDeadline(deadlineFor(value),wallNow,steadyNow);
        }
        rememberRows(value,wallNow,steadyNow);
        state.value = std::move(value);
        state.document = document;
        state.emptyDeadline.reset();
    }

    void rememberRows(const client::NoticeSnapshot& value,
        const std::chrono::system_clock::time_point wallNow,
        const std::chrono::steady_clock::time_point steadyNow)
    {
        for (const auto& notice : value.notices) {
            const auto key = std::tuple(value.audience,notice.id,notice.revision);
            const auto deadline = processDeadline(notice.endsAt,wallNow,steadyNow);
            const auto found = noticeRowEnds_.find(key);
            if (found != noticeRowEnds_.end()) {
                found->second = (std::min)(found->second,deadline);
            } else if (noticeRowEnds_.size() < MaximumRememberedNoticeRows) {
                noticeRowEnds_.emplace(key,deadline);
            }
            // At the bounded process-memory ceiling, unseen rows get an
            // already-ended deadline in the snapshot. Evicting an old row
            // would allow its immutable revision to revive on wall rollback.
        }
    }

    void rememberRows(const client::StatusSnapshot&, std::chrono::system_clock::time_point,
        std::chrono::steady_clock::time_point) {}

    template <typename Value, typename Accept>
    void load(ResourceState<Value>& state, profile::FileManifestCache& cache,
        const std::string& stateId, Accept accept)
    {
        state.loaded = true;
        // Re-reading old disk bytes must not replace a process-local 404,
        // even after its freshness expires. Only a new accepted publication
        // may restore display authority.
        if (state.emptyDeadline) return;
        const auto loaded = cache.load(stateId);
        if (!loaded.loaded()) {
            state.cacheError = loaded.error;
            state.cacheAuthenticated = false;
            auto presence = profile::VersionRecordPresence::Failure;
            try { presence = versionStore_.recordPresence(stateId); } catch (...) { }
            if (presence == profile::VersionRecordPresence::Failure) {
                state.trustError = client::SignedPolicyError::VersionStoreFailure;
            } else {
                state.trustError = client::SignedPolicyError::None;
            }
            return;
        }
        const auto accepted = accept(loaded.document);
        state.trustError = accepted.error;
        if (!accepted.authenticated()) {
            state.cacheAuthenticated = false;
            return;
        }
        remember(state, *accepted.snapshot, loaded.document);
        state.etag = documentEtag(loaded.document);
        state.cacheError = profile::ManifestCacheError::None;
        state.cacheAuthenticated = true;
        state.apiError = client::ClientApiError::None;
    }

    template <typename Value, typename Accept>
    void fetch(ResourceState<Value>& state, profile::FileManifestCache& cache,
        const std::string& stateId, const client::ClientSignedResource resource,
        const std::string_view locale, Accept accept)
    {
        if (state.emptyDeadline && steadyClock_() < *state.emptyDeadline) return;
        client::ClientApiResult<client::SignedResourceResponse> response;
        try { response = fetch_(resource, state.etag, locale); }
        catch (...) { response.error = client::ClientApiError::TransportFailure; }
        state.apiError = response.error;
        if (!response.succeeded()) return;
        if (!response.value->available) {
            // QtNetworkClientApi maps an authenticated successful HTTP 404 to
            // this response. Failures remain errors and cannot manufacture an
            // empty publication. Wall-clock changes cannot extend this cache.
            state.emptyDeadline = steadyClock_() + EmptyPublicationLifetime;
            return;
        }
        const auto& document = response.value->status == client::ProfileFetchStatus::NotModified
            ? state.document : response.value->document;
        if (document.empty()) {
            state.apiError = client::ClientApiError::InvalidResponse;
            return;
        }
        const auto accepted = accept(document);
        state.trustError = accepted.error;
        if (!accepted.accepted()) return;
        const auto cacheError = cache.store(stateId, document);
        remember(state, *accepted.snapshot, document);
        state.cacheError = cacheError;
        state.cacheAuthenticated = cacheError == profile::ManifestCacheError::None;
        state.etag = response.value->etag.empty() ? documentEtag(document) : response.value->etag;
    }

    template <typename Value>
    [[nodiscard]] ClientMetadataResourceSnapshot<Value> describe(const ResourceState<Value>& state) const
    {
        if (state.emptyDeadline) {
            return {.fresh = steadyClock_() < *state.emptyDeadline, .empty = true,
                .apiError = state.apiError, .trustError = state.trustError, .cacheError = state.cacheError,
                .freshnessDeadline = state.emptyDeadline};
        }
        return {.value = state.value, .available = state.value.has_value(),
            .fresh = state.value && state.cacheAuthenticated && state.cacheError == profile::ManifestCacheError::None &&
                state.deadline && steadyClock_() < *state.deadline && freshAt(*state.value),
            .apiError = state.apiError, .trustError = state.trustError, .cacheError = state.cacheError,
            .freshnessDeadline = state.deadline};
    }

    SignedClientMetadataConfiguration configuration_;
    profile::IManifestVersionStore& versionStore_;
    const profile::IWallClock& wallClock_;
    ClientMetadataFetch fetch_;
    ClientMetadataSteadyClock steadyClock_;
    profile::FileManifestCache noticesCache_;
    profile::FileManifestCache statusCache_;
    std::map<std::string, ResourceState<client::NoticeSnapshot>> noticesStates_;
    ResourceState<client::StatusSnapshot> status_;
    std::map<std::tuple<std::string,std::string,std::uint64_t>,std::chrono::steady_clock::time_point> noticeRowEnds_;
};

SignedClientMetadataRuntime::SignedClientMetadataRuntime(SignedClientMetadataConfiguration configuration,
    profile::IManifestVersionStore& versionStore, const profile::IWallClock& wallClock,
    ClientMetadataFetch fetch, ClientMetadataSteadyClock steadyClock)
    : impl_(std::make_unique<Impl>(std::move(configuration), versionStore, wallClock, std::move(fetch), std::move(steadyClock))) {}
SignedClientMetadataRuntime::~SignedClientMetadataRuntime() = default;

ClientMetadataSnapshot SignedClientMetadataRuntime::loadCached(const std::string_view device,
    const std::string_view locale, client::NoticeContext context, std::vector<std::string> origins)
{ return impl_->run(false, device, locale, std::move(context), std::move(origins)); }
ClientMetadataSnapshot SignedClientMetadataRuntime::refresh(const std::string_view device,
    const std::string_view locale, client::NoticeContext context, std::vector<std::string> origins)
{ return impl_->run(true, device, locale, std::move(context), std::move(origins)); }

} // namespace devour::app
