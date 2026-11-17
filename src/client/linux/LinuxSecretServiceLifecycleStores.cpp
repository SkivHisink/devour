#include "client/linux/LinuxSecretServiceLifecycleStores.h"

#if defined(__linux__) || \
    defined(DEVOUR_LINUX_STORAGE_HOST_CONTRACT)

#include "client/CatalogRefreshStateRecordCodec.h"
#include "client/ClientControlOperationAtomicJournal.h"
#include "client/DeviceCredentialRecordCodec.h"
#include "client/PendingEnrollmentRecordCodec.h"
#include "client/linux/LinuxSecretServiceRecordStore.h"
#include "failover/FailoverStateAtomicStore.h"
#include "profile/ManifestVersionAtomicStore.h"
#include "profile/SecretBytes.h"
#include "profile/StorageSupport.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {

using SecretError =
    devour::client::linux_secure::LinuxSecretServiceRecordError;

[[nodiscard]] std::span<const std::uint8_t> asBytes(
    const std::string_view value) noexcept
{
    return {
        reinterpret_cast<const std::uint8_t*>(value.data()),
        value.size(),
    };
}

[[nodiscard]] std::string pendingBinding(
    const std::string_view idempotencyKey,
    const std::string_view challengeId)
{
    std::string binding;
    binding.reserve(idempotencyKey.size() + challengeId.size());
    binding.append(idempotencyKey);
    binding.append(challengeId);
    return binding;
}

} // namespace

namespace devour::client {
namespace {

constexpr std::string_view DeviceAccount = "device-credentials-v1";
constexpr std::string_view PendingAccount = "pending-enrollment-v1";
constexpr std::string_view CatalogAccountPrefix = "catalog-refresh-v1:";
constexpr std::string_view ControlAccount =
    "client-control-operation-v1";
constexpr std::size_t MaximumCredentialRecordSize = 64U * 1024U;
constexpr std::size_t MaximumPendingRecordSize = 64U * 1024U;
constexpr std::size_t MaximumCatalogRecordSize = 1024U;
constexpr std::size_t MaximumControlRecordSize = 16U * 1024U;

[[nodiscard]] DeviceCredentialStoreError mapCredentialSaveError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return DeviceCredentialStoreError::None;
    case SecretError::InvalidRecord:
        return DeviceCredentialStoreError::InvalidRecord;
    case SecretError::AccessDenied:
        return DeviceCredentialStoreError::ProtectFailure;
    case SecretError::NotFound:
    case SecretError::DecodeFailure:
    case SecretError::Conflict:
    case SecretError::StorageFailure:
        return DeviceCredentialStoreError::StorageFailure;
    }
    return DeviceCredentialStoreError::StorageFailure;
}

[[nodiscard]] DeviceCredentialLoad mapCredentialLoadError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::NotFound:
        return {.error = DeviceCredentialStoreError::NotFound};
    case SecretError::AccessDenied:
    case SecretError::DecodeFailure:
        return {.error = DeviceCredentialStoreError::UnprotectFailure};
    case SecretError::InvalidRecord:
        return {.error = DeviceCredentialStoreError::InvalidRecord};
    case SecretError::None:
    case SecretError::Conflict:
    case SecretError::StorageFailure:
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
    return {.error = DeviceCredentialStoreError::StorageFailure};
}

[[nodiscard]] PendingEnrollmentStoreError mapPendingSaveError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return PendingEnrollmentStoreError::None;
    case SecretError::InvalidRecord:
        return PendingEnrollmentStoreError::InvalidRecord;
    case SecretError::AccessDenied:
        return PendingEnrollmentStoreError::ProtectFailure;
    case SecretError::NotFound:
    case SecretError::DecodeFailure:
    case SecretError::Conflict:
    case SecretError::StorageFailure:
        return PendingEnrollmentStoreError::StorageFailure;
    }
    return PendingEnrollmentStoreError::StorageFailure;
}

[[nodiscard]] PendingEnrollmentLoad mapPendingLoadError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::NotFound:
        return {.error = PendingEnrollmentStoreError::NotFound};
    case SecretError::AccessDenied:
    case SecretError::DecodeFailure:
        return {.error = PendingEnrollmentStoreError::UnprotectFailure};
    case SecretError::InvalidRecord:
        return {.error = PendingEnrollmentStoreError::InvalidRecord};
    case SecretError::None:
    case SecretError::Conflict:
    case SecretError::StorageFailure:
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
    return {.error = PendingEnrollmentStoreError::StorageFailure};
}

[[nodiscard]] CatalogRefreshStateStoreError mapCatalogSaveError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return CatalogRefreshStateStoreError::None;
    case SecretError::AccessDenied:
        return CatalogRefreshStateStoreError::ProtectFailure;
    case SecretError::InvalidRecord:
        return CatalogRefreshStateStoreError::InvalidState;
    case SecretError::NotFound:
    case SecretError::DecodeFailure:
    case SecretError::Conflict:
    case SecretError::StorageFailure:
        return CatalogRefreshStateStoreError::WriteFailure;
    }
    return CatalogRefreshStateStoreError::WriteFailure;
}

[[nodiscard]] CatalogRefreshStateLoad mapCatalogLoadError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::NotFound:
        return {.error = CatalogRefreshStateStoreError::NotFound};
    case SecretError::AccessDenied:
    case SecretError::DecodeFailure:
    case SecretError::InvalidRecord:
        return {.error = CatalogRefreshStateStoreError::UnprotectFailure};
    case SecretError::None:
    case SecretError::Conflict:
    case SecretError::StorageFailure:
        return {.error = CatalogRefreshStateStoreError::ReadFailure};
    }
    return {.error = CatalogRefreshStateStoreError::ReadFailure};
}

[[nodiscard]] ClientControlOperationRecordBackendError mapControlLoadError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return ClientControlOperationRecordBackendError::None;
    case SecretError::NotFound:
        return ClientControlOperationRecordBackendError::NotFound;
    case SecretError::AccessDenied:
    case SecretError::DecodeFailure:
        return ClientControlOperationRecordBackendError::UnprotectFailure;
    case SecretError::InvalidRecord:
        return ClientControlOperationRecordBackendError::InvalidRecord;
    case SecretError::Conflict:
        return ClientControlOperationRecordBackendError::Conflict;
    case SecretError::StorageFailure:
        return ClientControlOperationRecordBackendError::StorageFailure;
    }
    return ClientControlOperationRecordBackendError::StorageFailure;
}

[[nodiscard]] ClientControlOperationRecordBackendError mapControlWriteError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return ClientControlOperationRecordBackendError::None;
    case SecretError::NotFound:
        return ClientControlOperationRecordBackendError::NotFound;
    case SecretError::Conflict:
        return ClientControlOperationRecordBackendError::Conflict;
    case SecretError::InvalidRecord:
        return ClientControlOperationRecordBackendError::InvalidRecord;
    case SecretError::AccessDenied:
        return ClientControlOperationRecordBackendError::ProtectFailure;
    case SecretError::DecodeFailure:
    case SecretError::StorageFailure:
        return ClientControlOperationRecordBackendError::StorageFailure;
    }
    return ClientControlOperationRecordBackendError::StorageFailure;
}

class LinuxControlRecordBackend final
    : public IClientControlOperationRecordBackend {
public:
    explicit LinuxControlRecordBackend(std::string service)
        : store_(
              std::move(service),
              std::string(ControlAccount),
              MaximumControlRecordSize)
    {
    }

    [[nodiscard]] ClientControlOperationRecordBackendLoad load() override
    {
        auto loaded = store_.load();
        if (!loaded.loaded()) {
            return {.error = mapControlLoadError(loaded.error)};
        }
        return {
            .record = std::move(loaded.record),
            .error = ClientControlOperationRecordBackendError::None,
        };
    }

    [[nodiscard]] ClientControlOperationRecordBackendError addIfAbsent(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    {
        return mapControlWriteError(store_.addIfAbsent(record, binding));
    }

    [[nodiscard]] ClientControlOperationRecordBackendError
    replaceIfBindingMatches(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        return mapControlWriteError(store_.replaceIfBindingMatches(
            record, expectedBinding, replacementBinding));
    }

    [[nodiscard]] ClientControlOperationRecordBackendError
    removeIfBindingMatches(
        const std::span<const std::uint8_t> binding) override
    {
        const auto result = store_.removeIfBindingMatches(binding);
        return result == SecretError::NotFound
            ? ClientControlOperationRecordBackendError::Conflict
            : mapControlWriteError(result);
    }

private:
    linux_secure::LinuxSecretServiceRecordStore store_;
};

} // namespace

class LinuxSecretServiceDeviceCredentialStore::Impl final {
public:
    explicit Impl(std::string service)
        : store_(
              std::move(service),
              std::string(DeviceAccount),
              MaximumCredentialRecordSize)
    {
    }
    linux_secure::LinuxSecretServiceRecordStore store_;
};

LinuxSecretServiceDeviceCredentialStore::
    LinuxSecretServiceDeviceCredentialStore(std::string service)
    : impl_(std::make_unique<Impl>(std::move(service)))
{
}

LinuxSecretServiceDeviceCredentialStore::
    ~LinuxSecretServiceDeviceCredentialStore() = default;

DeviceCredentialStoreError
LinuxSecretServiceDeviceCredentialStore::save(
    const EnrolledDeviceCredentials& credentials)
{
    try {
        if (!credential_record::isValid(credentials)) {
            return DeviceCredentialStoreError::InvalidRecord;
        }
        profile::SecretBytes record(
            credential_record::serialize(credentials));
        return mapCredentialSaveError(impl_->store_.save(
            record.bytes(), asBytes(credentials.deviceId)));
    } catch (...) {
        return DeviceCredentialStoreError::StorageFailure;
    }
}

DeviceCredentialLoad LinuxSecretServiceDeviceCredentialStore::load()
{
    try {
        auto loaded = impl_->store_.load();
        if (!loaded.loaded()) {
            return mapCredentialLoadError(loaded.error);
        }
        auto credentials = credential_record::parse(loaded.record.bytes());
        if (!credentials) {
            return {.error = DeviceCredentialStoreError::InvalidRecord};
        }
        return {
            .credentials = std::move(credentials),
            .error = DeviceCredentialStoreError::None,
        };
    } catch (...) {
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
}

DeviceCredentialClearDecision
LinuxSecretServiceDeviceCredentialStore::clearAuthorized(
    const AuthorizedDeviceCredentialClear& request)
{
    try {
        if (!profile::storage::isCanonicalUuid(
                request.expectedDeviceId) ||
            !credential_record::isValidLifecycleOperationId(
                request.lifecycleOperationId)) {
            return DeviceCredentialClearDecision::InvalidRequest;
        }
        auto loaded = load();
        if (loaded.error == DeviceCredentialStoreError::NotFound) {
            return DeviceCredentialClearDecision::NotFound;
        }
        if (!loaded.loaded()) {
            return DeviceCredentialClearDecision::Failure;
        }
        if (loaded.credentials->deviceId != request.expectedDeviceId) {
            return DeviceCredentialClearDecision::DeviceMismatch;
        }
        const auto result = impl_->store_.removeIfBindingMatches(
            asBytes(request.expectedDeviceId));
        if (result == SecretError::None) {
            return DeviceCredentialClearDecision::Cleared;
        }
        if (result == SecretError::NotFound) {
            return DeviceCredentialClearDecision::NotFound;
        }
        return DeviceCredentialClearDecision::Failure;
    } catch (...) {
        return DeviceCredentialClearDecision::Failure;
    }
}

class LinuxSecretServicePendingEnrollmentStore::Impl final {
public:
    explicit Impl(std::string service)
        : store_(
              std::move(service),
              std::string(PendingAccount),
              MaximumPendingRecordSize)
    {
    }
    linux_secure::LinuxSecretServiceRecordStore store_;
};

LinuxSecretServicePendingEnrollmentStore::
    LinuxSecretServicePendingEnrollmentStore(std::string service)
    : impl_(std::make_unique<Impl>(std::move(service)))
{
}

LinuxSecretServicePendingEnrollmentStore::
    ~LinuxSecretServicePendingEnrollmentStore() = default;

PendingEnrollmentStoreError
LinuxSecretServicePendingEnrollmentStore::save(
    const PendingEnrollmentCompletion& pending)
{
    try {
        if (!pending_enrollment_record::isValid(pending)) {
            return PendingEnrollmentStoreError::InvalidRecord;
        }
        profile::SecretBytes record(
            pending_enrollment_record::serialize(pending));
        const std::string binding = pendingBinding(
            pending.idempotencyKey, pending.challengeId);
        return mapPendingSaveError(
            impl_->store_.save(record.bytes(), asBytes(binding)));
    } catch (...) {
        return PendingEnrollmentStoreError::StorageFailure;
    }
}

PendingEnrollmentLoad LinuxSecretServicePendingEnrollmentStore::load()
{
    try {
        auto loaded = impl_->store_.load();
        if (!loaded.loaded()) {
            return mapPendingLoadError(loaded.error);
        }
        auto pending =
            pending_enrollment_record::parse(loaded.record.bytes());
        if (!pending) {
            return {.error = PendingEnrollmentStoreError::InvalidRecord};
        }
        return {
            .pending = std::move(pending),
            .error = PendingEnrollmentStoreError::None,
        };
    } catch (...) {
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
}

PendingEnrollmentClearDecision
LinuxSecretServicePendingEnrollmentStore::clear()
{
    const auto result = impl_->store_.remove();
    if (result == SecretError::None) {
        return PendingEnrollmentClearDecision::Cleared;
    }
    return result == SecretError::NotFound
        ? PendingEnrollmentClearDecision::NotFound
        : PendingEnrollmentClearDecision::Failure;
}

PendingEnrollmentResetDecision
LinuxSecretServicePendingEnrollmentStore::resetAuthorized(
    const AuthorizedPendingEnrollmentReset& request)
{
    try {
        if (!pending_enrollment_record::isValidResetRequest(request)) {
            return PendingEnrollmentResetDecision::InvalidRequest;
        }
        auto loaded = load();
        if (loaded.error == PendingEnrollmentStoreError::NotFound) {
            return PendingEnrollmentResetDecision::NotFound;
        }
        if (!loaded.loaded()) {
            return PendingEnrollmentResetDecision::Failure;
        }
        if (loaded.pending->idempotencyKey !=
                request.expectedIdempotencyKey ||
            loaded.pending->challengeId != request.expectedChallengeId) {
            return PendingEnrollmentResetDecision::PendingMismatch;
        }
        const std::string binding = pendingBinding(
            request.expectedIdempotencyKey,
            request.expectedChallengeId);
        const auto result =
            impl_->store_.removeIfBindingMatches(asBytes(binding));
        if (result == SecretError::None) {
            return PendingEnrollmentResetDecision::Reset;
        }
        return result == SecretError::NotFound
            ? PendingEnrollmentResetDecision::NotFound
            : PendingEnrollmentResetDecision::Failure;
    } catch (...) {
        return PendingEnrollmentResetDecision::Failure;
    }
}

class LinuxSecretServiceCatalogRefreshStateStore::Impl final {
public:
    Impl(std::string service, std::string stateId)
        : store_(
              std::move(service),
              std::string(CatalogAccountPrefix) + stateId,
              MaximumCatalogRecordSize),
          stateId_(std::move(stateId))
    {
        if (!catalog_refresh_record::isValidStateId(stateId_)) {
            throw std::invalid_argument(
                "invalid Linux catalog-refresh state identity");
        }
    }
    linux_secure::LinuxSecretServiceRecordStore store_;
    std::string stateId_;
};

LinuxSecretServiceCatalogRefreshStateStore::
    LinuxSecretServiceCatalogRefreshStateStore(
        std::string service,
        std::string stateId)
    : impl_(std::make_unique<Impl>(
          std::move(service), std::move(stateId)))
{
}

LinuxSecretServiceCatalogRefreshStateStore::
    ~LinuxSecretServiceCatalogRefreshStateStore() = default;

CatalogRefreshStateLoad
LinuxSecretServiceCatalogRefreshStateStore::load()
{
    try {
        auto loaded = impl_->store_.load();
        if (!loaded.loaded()) {
            return mapCatalogLoadError(loaded.error);
        }
        const auto state = catalog_refresh_record::parse(
            impl_->stateId_, loaded.record.bytes());
        if (!state) {
            return {
                .error = CatalogRefreshStateStoreError::UnprotectFailure,
            };
        }
        return {
            .state = *state,
            .error = CatalogRefreshStateStoreError::None,
        };
    } catch (...) {
        return {.error = CatalogRefreshStateStoreError::ReadFailure};
    }
}

CatalogRefreshStateStoreError
LinuxSecretServiceCatalogRefreshStateStore::save(
    const CatalogRefreshState& state)
{
    try {
        if (!isValidCatalogRefreshState(state)) {
            return CatalogRefreshStateStoreError::InvalidState;
        }
        profile::SecretBytes record(
            catalog_refresh_record::serialize(impl_->stateId_, state));
        return mapCatalogSaveError(impl_->store_.save(
            record.bytes(), asBytes(impl_->stateId_)));
    } catch (...) {
        return CatalogRefreshStateStoreError::WriteFailure;
    }
}

class LinuxSecretServiceClientControlOperationJournal::Impl final {
public:
    explicit Impl(std::string service)
        : backend_(std::move(service)), journal_(backend_)
    {
    }
    LinuxControlRecordBackend backend_;
    ClientControlOperationAtomicJournal journal_;
};

LinuxSecretServiceClientControlOperationJournal::
    LinuxSecretServiceClientControlOperationJournal(std::string service)
    : impl_(std::make_unique<Impl>(std::move(service)))
{
}

LinuxSecretServiceClientControlOperationJournal::
    ~LinuxSecretServiceClientControlOperationJournal() = default;

ClientControlOperationJournalError
LinuxSecretServiceClientControlOperationJournal::prepare(
    const ClientControlOperationRecord& record)
{
    return impl_->journal_.prepare(record);
}

ClientControlOperationJournalError
LinuxSecretServiceClientControlOperationJournal::markRefreshApplied(
    const std::string_view idempotencyKey,
    const SessionTokens& response)
{
    return impl_->journal_.markRefreshApplied(idempotencyKey, response);
}

ClientControlOperationJournalError
LinuxSecretServiceClientControlOperationJournal::markMutationApplied(
    const std::string_view idempotencyKey,
    const std::string_view lifecycleOperationId)
{
    return impl_->journal_.markMutationApplied(
        idempotencyKey, lifecycleOperationId);
}

ClientControlOperationLoad
LinuxSecretServiceClientControlOperationJournal::load()
{
    return impl_->journal_.load();
}

ClientControlOperationJournalError
LinuxSecretServiceClientControlOperationJournal::clear(
    const std::string_view idempotencyKey)
{
    return impl_->journal_.clear(idempotencyKey);
}

ClientControlOperationResetDecision
LinuxSecretServiceClientControlOperationJournal::resetAuthorized(
    const AuthorizedClientControlOperationReset& request)
{
    return impl_->journal_.resetAuthorized(request);
}

} // namespace devour::client

namespace devour::profile {
namespace {

constexpr std::string_view ManifestAccountPrefix =
    "manifest-version-v1:";
constexpr std::string_view ManifestValidationAccount =
    "manifest-version-v1:configuration";
constexpr std::size_t MaximumManifestRecordSize = 1024U;

[[nodiscard]] ManifestVersionRecordBackendError mapManifestError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return ManifestVersionRecordBackendError::None;
    case SecretError::NotFound:
        return ManifestVersionRecordBackendError::NotFound;
    case SecretError::Conflict:
        return ManifestVersionRecordBackendError::Conflict;
    case SecretError::AccessDenied:
    case SecretError::DecodeFailure:
    case SecretError::InvalidRecord:
    case SecretError::StorageFailure:
        return ManifestVersionRecordBackendError::Failure;
    }
    return ManifestVersionRecordBackendError::Failure;
}

class LinuxManifestRecordBackend final
    : public IManifestVersionRecordBackend {
public:
    explicit LinuxManifestRecordBackend(std::string service)
        : service_(std::move(service))
    {
        [[maybe_unused]] const client::linux_secure::
            LinuxSecretServiceRecordStore validation(
                service_,
                std::string(ManifestValidationAccount),
                MaximumManifestRecordSize);
    }

    [[nodiscard]] ManifestVersionRecordBackendLoad load(
        const std::string_view storageKey) override
    {
        auto loaded = storeFor(storageKey).load();
        if (!loaded.loaded()) {
            return {.error = mapManifestError(loaded.error)};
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
        return mapManifestError(
            storeFor(storageKey).addIfAbsent(record, binding));
    }

    [[nodiscard]] ManifestVersionRecordBackendError
    replaceIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        return mapManifestError(
            storeFor(storageKey).replaceIfBindingMatches(
                record, expectedBinding, replacementBinding));
    }

    [[nodiscard]] ManifestVersionRecordBackendError
    removeIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> binding) override
    {
        return mapManifestError(
            storeFor(storageKey).removeIfBindingMatches(binding));
    }

private:
    [[nodiscard]] client::linux_secure::LinuxSecretServiceRecordStore
    storeFor(const std::string_view storageKey) const
    {
        return {
            service_,
            std::string(ManifestAccountPrefix) + std::string(storageKey),
            MaximumManifestRecordSize,
        };
    }

    std::string service_;
};

} // namespace

class LinuxSecretServiceManifestVersionStore::Impl final {
public:
    explicit Impl(std::string service)
        : backend_(std::move(service)), store_(backend_)
    {
    }
    LinuxManifestRecordBackend backend_;
    ManifestVersionAtomicStore store_;
};

LinuxSecretServiceManifestVersionStore::
    LinuxSecretServiceManifestVersionStore(std::string service)
    : impl_(std::make_unique<Impl>(std::move(service)))
{
}

LinuxSecretServiceManifestVersionStore::
    ~LinuxSecretServiceManifestVersionStore() = default;

VersionRecordPresence LinuxSecretServiceManifestVersionStore::recordPresence(
    const std::string_view stateId)
{
    return impl_->store_.recordPresence(stateId);
}

VersionDecision LinuxSecretServiceManifestVersionStore::checkAndAdvance(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return impl_->store_.checkAndAdvance(
        profileId, version, canonicalDigest);
}

VersionDecision
LinuxSecretServiceManifestVersionStore::checkAndAdvanceEpoch(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::uint64_t epoch,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return impl_->store_.checkAndAdvanceEpoch(
        profileId, version, epoch, canonicalDigest);
}

VersionResetDecision
LinuxSecretServiceManifestVersionStore::resetAuthorized(
    const AuthorizedManifestVersionReset& request)
{
    return impl_->store_.resetAuthorized(request);
}

} // namespace devour::profile

namespace devour::failover {
namespace {

constexpr std::string_view FailoverAccountPrefix = "failover-state-v2:";
constexpr std::string_view FailoverValidationAccount =
    "failover-state-v2:configuration";
constexpr std::size_t MaximumFailoverRecordSize = 4096U;

[[nodiscard]] FailoverStateRecordBackendError mapFailoverError(
    const SecretError error) noexcept
{
    switch (error) {
    case SecretError::None:
        return FailoverStateRecordBackendError::None;
    case SecretError::NotFound:
        return FailoverStateRecordBackendError::NotFound;
    case SecretError::Conflict:
        return FailoverStateRecordBackendError::Conflict;
    case SecretError::AccessDenied:
    case SecretError::DecodeFailure:
    case SecretError::InvalidRecord:
    case SecretError::StorageFailure:
        return FailoverStateRecordBackendError::Failure;
    }
    return FailoverStateRecordBackendError::Failure;
}

class LinuxFailoverRecordBackend final
    : public IFailoverStateRecordBackend {
public:
    explicit LinuxFailoverRecordBackend(std::string service)
        : service_(std::move(service))
    {
        [[maybe_unused]] const client::linux_secure::
            LinuxSecretServiceRecordStore validation(
                service_,
                std::string(FailoverValidationAccount),
                MaximumFailoverRecordSize);
    }

    [[nodiscard]] FailoverStateRecordBackendLoad load(
        const std::string_view storageKey) override
    {
        auto loaded = storeFor(storageKey).load();
        if (!loaded.loaded()) {
            return {.error = mapFailoverError(loaded.error)};
        }
        return {
            .record = std::move(loaded.record),
            .error = FailoverStateRecordBackendError::None,
        };
    }

    [[nodiscard]] FailoverStateRecordBackendError addIfAbsent(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    {
        return mapFailoverError(
            storeFor(storageKey).addIfAbsent(record, binding));
    }

    [[nodiscard]] FailoverStateRecordBackendError
    replaceIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        return mapFailoverError(
            storeFor(storageKey).replaceIfBindingMatches(
                record, expectedBinding, replacementBinding));
    }

    [[nodiscard]] FailoverStateRecordBackendError
    removeIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> binding) override
    {
        const auto result =
            storeFor(storageKey).removeIfBindingMatches(binding);
        return result == SecretError::NotFound
            ? FailoverStateRecordBackendError::Conflict
            : mapFailoverError(result);
    }

private:
    [[nodiscard]] client::linux_secure::LinuxSecretServiceRecordStore
    storeFor(const std::string_view storageKey) const
    {
        return {
            service_,
            std::string(FailoverAccountPrefix) + std::string(storageKey),
            MaximumFailoverRecordSize,
        };
    }

    std::string service_;
};

} // namespace

class LinuxSecretServiceFailoverStateStore::Impl final {
public:
    explicit Impl(std::string service)
        : backend_(std::move(service)), store_(backend_)
    {
    }
    LinuxFailoverRecordBackend backend_;
    FailoverStateAtomicStore store_;
};

LinuxSecretServiceFailoverStateStore::
    LinuxSecretServiceFailoverStateStore(std::string service)
    : impl_(std::make_unique<Impl>(std::move(service)))
{
}

LinuxSecretServiceFailoverStateStore::
    ~LinuxSecretServiceFailoverStateStore() = default;

FailoverStateLoadResult LinuxSecretServiceFailoverStateStore::load(
    const FailoverStateContext& context)
{
    return impl_->store_.load(context);
}

FailoverStateSaveResult LinuxSecretServiceFailoverStateStore::save(
    const FailoverStateContext& context,
    const std::uint64_t expectedRevision,
    const PersistedFailoverState& state)
{
    return impl_->store_.save(context, expectedRevision, state);
}

FailoverStateResetDecision
LinuxSecretServiceFailoverStateStore::resetAuthorized(
    const AuthorizedFailoverStateReset& request)
{
    return impl_->store_.resetAuthorized(request);
}

FailoverStatePruneResult
LinuxSecretServiceFailoverStateStore::pruneAuthorized(
    const AuthorizedFailoverStatePrune& request)
{
    return impl_->store_.pruneAuthorized(request);
}

} // namespace devour::failover

#endif
