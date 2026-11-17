#include "app/CachedSubscriptionOnlyRuntime.h"

#include "profile/StorageSupport.h"

#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>

namespace devour::app {
namespace {

// Generic signed-envelope verification calls checkAndAdvance. Cache-only
// composition replaces that operation with an atomic existing-record check,
// so a floor deleted after the presence preflight can never be recreated.
class ExistingOnlyVersionStore final : public profile::IManifestVersionStore {
public:
    explicit ExistingOnlyVersionStore(profile::IManifestVersionStore& store) : store_(store) {}

    [[nodiscard]] profile::VersionRecordPresence recordPresence(const std::string_view stateId) override
    {
        try { return store_.recordPresence(stateId); }
        catch (...) { return profile::VersionRecordPresence::Failure; }
    }

    [[nodiscard]] profile::VersionDecision checkAndAdvance(const std::string_view stateId,
        const std::uint64_t version,const std::span<const std::uint8_t,32> digest) override
    {
        return checkExisting(stateId,version,digest);
    }

    [[nodiscard]] profile::VersionDecision checkExisting(const std::string_view stateId,
        const std::uint64_t version,const std::span<const std::uint8_t,32> digest) override
    {
        try {
            const auto decision=store_.checkExisting(stateId,version,digest);
            switch(decision) {
            case profile::VersionDecision::Idempotent:
            case profile::VersionDecision::Rollback:
            case profile::VersionDecision::Conflict: return decision;
            default: return profile::VersionDecision::Failure;
            }
        } catch (...) { return profile::VersionDecision::Failure; }
    }
private:
    profile::IManifestVersionStore& store_;
};

} // namespace

class CachedSubscriptionOnlyRuntime::Impl final {
public:
    Impl(CachedSubscriptionOnlyConfiguration configuration,
        std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
        std::shared_ptr<profile::IManifestVersionStore> policyVersionStore)
        : credentialStore_(std::move(credentialStore)), policyVersionStore_(std::move(policyVersionStore)),
          wallClock_(configuration.wallClock ? std::move(configuration.wallClock)
              : std::make_shared<profile::SystemWallClock>())
    {
        if (!credentialStore_ || !policyVersionStore_ || configuration.rootDirectory.empty() ||
            !configuration.rootDirectory.is_absolute()) throw std::invalid_argument("invalid cache-only subscription composition");
        existingOnlyStore_=std::make_unique<ExistingOnlyVersionStore>(*policyVersionStore_);
        subscription_ = std::make_unique<SignedSubscriptionRuntime>(SignedSubscriptionConfiguration{
            .cacheDirectory=configuration.rootDirectory/"subscription",.signingKeys=std::move(configuration.signingKeys),
            .currentClientVersion=configuration.currentClientVersion,
            .storageMutationAdmission=std::move(configuration.storageMutationAdmission)},*existingOnlyStore_,*wallClock_,
            [](std::string_view) { return client::ClientApiResult<client::SignedResourceResponse>{
                .error=client::ClientApiError::TransportFailure}; },
            [] { return client::ClientApiResult<client::SubscriptionStatus>{
                .error=client::ClientApiError::TransportFailure}; },std::move(configuration.steadyClock));
    }

    [[nodiscard]] client::DeviceCredentialStoreError loadIdentity()
    {
        deviceId_.clear();
        try {
            const auto loaded = credentialStore_->load();
            if (!loaded.loaded()) return loaded.error == client::DeviceCredentialStoreError::None
                ? client::DeviceCredentialStoreError::InvalidRecord : loaded.error;
            if (!profile::storage::isCanonicalUuid(loaded.credentials->deviceId) ||
                !profile::storage::isCanonicalUuid(loaded.credentials->profileId))
                return client::DeviceCredentialStoreError::InvalidRecord;
            deviceId_ = loaded.credentials->deviceId;
            return client::DeviceCredentialStoreError::None;
        } catch (...) { return client::DeviceCredentialStoreError::StorageFailure; }
    }

    [[nodiscard]] const std::string& deviceId() const noexcept { return deviceId_; }

    [[nodiscard]] ClientSubscriptionResourceSnapshot subscription(const bool refresh)
    {
        if (loadIdentity() != client::DeviceCredentialStoreError::None)
            return {.apiError=client::ClientApiError::InvalidRequest};
        const auto id = client::signedEnvelopeStateId("devour-subscription",2U,deviceId_);
        auto presence = profile::VersionRecordPresence::Failure;
        if (id) {
            presence = existingOnlyStore_->recordPresence(*id);
        }
        // A cache-only degraded composition cannot bootstrap a lost protected
        // floor from a file, or negotiate unsigned compatibility. Existing
        // records undergo authenticated existing-only/idempotent checking.
        if (presence != profile::VersionRecordPresence::Present) {
            return {.audience=deviceId_,.signedFloorPresence=presence,
                .apiError=refresh ? client::ClientApiError::TransportFailure : client::ClientApiError::None,
                .trustError=client::SignedPolicyError::VersionStoreFailure};
        }
        if (!refresh) return subscription_->loadCached(deviceId_);
        // Reauthenticate the actual cache before every sealed refresh. A
        // repaired floor or changed local file must not revive an old in-
        // memory value using only a successful presence query.
        (void)subscription_->loadCached(deviceId_);
        return subscription_->refresh(deviceId_);
    }

private:
    std::unique_ptr<client::IDeviceCredentialStore> credentialStore_;
    std::shared_ptr<profile::IManifestVersionStore> policyVersionStore_;
    std::unique_ptr<ExistingOnlyVersionStore> existingOnlyStore_;
    std::shared_ptr<const profile::IWallClock> wallClock_;
    std::unique_ptr<SignedSubscriptionRuntime> subscription_;
    std::string deviceId_;
};

CachedSubscriptionOnlyRuntime::CachedSubscriptionOnlyRuntime(CachedSubscriptionOnlyConfiguration configuration,
    std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
    std::shared_ptr<profile::IManifestVersionStore> policyVersionStore)
    : impl_(std::make_unique<Impl>(std::move(configuration),std::move(credentialStore),std::move(policyVersionStore))) {}
CachedSubscriptionOnlyRuntime::~CachedSubscriptionOnlyRuntime() = default;
client::DeviceCredentialStoreError CachedSubscriptionOnlyRuntime::loadProtectedIdentity()
{ return impl_->loadIdentity(); }

ClientLifecycleSnapshot CachedSubscriptionOnlyRuntime::bootstrap()
{
    const auto identityError = loadProtectedIdentity();
    return {.state=client::EnrollmentState::RecoveryRequired,
        .error=identityError == client::DeviceCredentialStoreError::None ? client::EnrollmentLifecycleError::None
            : client::EnrollmentLifecycleError::CredentialStoreFailure,
        .credentialStoreError=identityError,.profileReady=false,.initializationFailure=true,
        .serviceUnavailable=true,.credentialIdentityEvaluated=true,.enrolledDeviceId=impl_->deviceId()};
}
ClientLifecycleSnapshot CachedSubscriptionOnlyRuntime::observe()
{
    // Both paths only authenticate the local protected identity. --status
    // must retain the service-unavailable cause rather than inheriting the
    // generic SessionUnavailable default, which can ask an enrolled user for
    // an access key despite unchanged credentials.
    return bootstrap();
}
ClientSubscriptionResourceSnapshot CachedSubscriptionOnlyRuntime::loadCachedSubscriptionMetadata()
{ return impl_->subscription(false); }
ClientSubscriptionResourceSnapshot CachedSubscriptionOnlyRuntime::refreshSubscriptionMetadata()
{ return impl_->subscription(true); }

std::unique_ptr<IClientLifecycleRuntime> makeCachedSubscriptionOnlyRuntime(
    CachedSubscriptionOnlyConfiguration configuration,std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
    std::shared_ptr<profile::IManifestVersionStore> policyVersionStore)
{
    return std::make_unique<CachedSubscriptionOnlyRuntime>(std::move(configuration),std::move(credentialStore),std::move(policyVersionStore));
}
} // namespace devour::app
