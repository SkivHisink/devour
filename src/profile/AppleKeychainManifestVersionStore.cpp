#include "profile/AppleKeychainManifestVersionStore.h"

#if defined(__APPLE__)

#include "client/apple/AppleKeychainRecordStore.h"
#include "profile/ManifestVersionAtomicStore.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace devour::profile {
namespace {

constexpr std::string_view AccountPrefix = "manifest-version-v1:";
constexpr std::string_view ValidationAccount =
    "manifest-version-v1:configuration";
constexpr std::size_t MaximumSerializedRecordSize = 1024U;

[[nodiscard]] std::string accountFor(const std::string_view storageKey)
{
    return std::string(AccountPrefix) + std::string(storageKey);
}

[[nodiscard]] ManifestVersionRecordBackendError mapOperationError(
    const client::apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case client::apple::AppleKeychainRecordError::None:
        return ManifestVersionRecordBackendError::None;
    case client::apple::AppleKeychainRecordError::NotFound:
        return ManifestVersionRecordBackendError::NotFound;
    case client::apple::AppleKeychainRecordError::Conflict:
        return ManifestVersionRecordBackendError::Conflict;
    case client::apple::AppleKeychainRecordError::AccessDenied:
    case client::apple::AppleKeychainRecordError::DecodeFailure:
    case client::apple::AppleKeychainRecordError::InvalidRecord:
    case client::apple::AppleKeychainRecordError::StorageFailure:
        return ManifestVersionRecordBackendError::Failure;
    }
    return ManifestVersionRecordBackendError::Failure;
}

class AppleManifestVersionRecordBackend final
    : public IManifestVersionRecordBackend {
public:
    AppleManifestVersionRecordBackend(
        std::string service,
        std::string accessGroup)
        : service_(std::move(service)),
          accessGroup_(std::move(accessGroup))
    {
        // Validate configuration eagerly without reading or creating an item.
        [[maybe_unused]] const client::apple::AppleKeychainRecordStore
            validation(
                service_,
                std::string(ValidationAccount),
                accessGroup_,
                MaximumSerializedRecordSize);
    }

    [[nodiscard]] ManifestVersionRecordBackendLoad load(
        const std::string_view storageKey) override
    {
        auto loaded = storeFor(storageKey).load();
        if (!loaded.loaded()) {
            return {.error = mapOperationError(loaded.error)};
        }
        return {
            .record = std::move(loaded.record),
            .error = ManifestVersionRecordBackendError::None,
        };
    }

    [[nodiscard]] ManifestVersionRecordBackendError addIfAbsent(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    {
        return mapOperationError(
            storeFor(storageKey).addIfAbsent(record, binding));
    }

    [[nodiscard]] ManifestVersionRecordBackendError
    replaceIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        return mapOperationError(
            storeFor(storageKey).replaceIfBindingMatches(
                record, expectedBinding, replacementBinding));
    }

    [[nodiscard]] ManifestVersionRecordBackendError
    removeIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> binding) override
    {
        return mapOperationError(
            storeFor(storageKey).removeIfBindingMatches(binding));
    }

private:
    [[nodiscard]] client::apple::AppleKeychainRecordStore storeFor(
        const std::string_view storageKey) const
    {
        return {
            service_,
            accountFor(storageKey),
            accessGroup_,
            MaximumSerializedRecordSize,
        };
    }

    std::string service_;
    std::string accessGroup_;
};

} // namespace

class AppleKeychainManifestVersionStore::Impl final {
public:
    Impl(std::string service, std::string accessGroup)
        : backend_(std::move(service), std::move(accessGroup)),
          store_(backend_)
    {
    }

    AppleManifestVersionRecordBackend backend_;
    ManifestVersionAtomicStore store_;
};

AppleKeychainManifestVersionStore::AppleKeychainManifestVersionStore(
    std::string service,
    std::string accessGroup)
    : impl_(std::make_unique<Impl>(
          std::move(service), std::move(accessGroup)))
{
}

AppleKeychainManifestVersionStore::~AppleKeychainManifestVersionStore() =
    default;

VersionRecordPresence AppleKeychainManifestVersionStore::recordPresence(
    const std::string_view stateId)
{
    return impl_->store_.recordPresence(stateId);
}

VersionDecision AppleKeychainManifestVersionStore::checkExisting(
    const std::string_view stateId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return impl_->store_.checkExisting(stateId, version, canonicalDigest);
}

VersionDecision AppleKeychainManifestVersionStore::checkAndAdvance(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return impl_->store_.checkAndAdvance(
        profileId, version, canonicalDigest);
}

VersionDecision AppleKeychainManifestVersionStore::checkAndAdvanceEpoch(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::uint64_t epoch,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return impl_->store_.checkAndAdvanceEpoch(
        profileId, version, epoch, canonicalDigest);
}

VersionResetDecision
AppleKeychainManifestVersionStore::resetAuthorized(
    const AuthorizedManifestVersionReset& request)
{
    return impl_->store_.resetAuthorized(request);
}

} // namespace devour::profile

#endif
