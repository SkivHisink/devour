#include "failover/AppleKeychainFailoverStateStore.h"

#if defined(__APPLE__)

#include "client/apple/AppleKeychainRecordStore.h"
#include "failover/FailoverStateAtomicStore.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace devour::failover {
namespace {

constexpr std::string_view AccountPrefix = "failover-state-v2:";
constexpr std::string_view ValidationAccount =
    "failover-state-v2:configuration";
constexpr std::size_t MaximumSerializedRecordSize = 4096U;

[[nodiscard]] std::string accountFor(const std::string_view storageKey)
{
    return std::string(AccountPrefix) + std::string(storageKey);
}

[[nodiscard]] FailoverStateRecordBackendError mapOperationError(
    const client::apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case client::apple::AppleKeychainRecordError::None:
        return FailoverStateRecordBackendError::None;
    case client::apple::AppleKeychainRecordError::NotFound:
        return FailoverStateRecordBackendError::NotFound;
    case client::apple::AppleKeychainRecordError::Conflict:
        return FailoverStateRecordBackendError::Conflict;
    case client::apple::AppleKeychainRecordError::AccessDenied:
    case client::apple::AppleKeychainRecordError::DecodeFailure:
    case client::apple::AppleKeychainRecordError::InvalidRecord:
    case client::apple::AppleKeychainRecordError::StorageFailure:
        return FailoverStateRecordBackendError::Failure;
    }
    return FailoverStateRecordBackendError::Failure;
}

class AppleFailoverStateRecordBackend final
    : public IFailoverStateRecordBackend {
public:
    AppleFailoverStateRecordBackend(
        std::string service,
        std::string accessGroup)
        : service_(std::move(service)),
          accessGroup_(std::move(accessGroup))
    {
        [[maybe_unused]] const client::apple::AppleKeychainRecordStore
            validation(
                service_,
                std::string(ValidationAccount),
                accessGroup_,
                MaximumSerializedRecordSize);
    }

    [[nodiscard]] FailoverStateRecordBackendLoad load(
        const std::string_view storageKey) override
    {
        auto loaded = storeFor(storageKey).load();
        if (!loaded.loaded()) {
            return {.error = mapOperationError(loaded.error)};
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
        return mapOperationError(
            storeFor(storageKey).addIfAbsent(record, binding));
    }

    [[nodiscard]] FailoverStateRecordBackendError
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

    [[nodiscard]] FailoverStateRecordBackendError
    removeIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> binding) override
    {
        const auto result =
            storeFor(storageKey).removeIfBindingMatches(binding);
        return result == client::apple::AppleKeychainRecordError::NotFound
            ? FailoverStateRecordBackendError::Conflict
            : mapOperationError(result);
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

class AppleKeychainFailoverStateStore::Impl final {
public:
    Impl(std::string service, std::string accessGroup)
        : backend_(std::move(service), std::move(accessGroup)),
          store_(backend_)
    {
    }

    AppleFailoverStateRecordBackend backend_;
    FailoverStateAtomicStore store_;
};

AppleKeychainFailoverStateStore::AppleKeychainFailoverStateStore(
    std::string service,
    std::string accessGroup)
    : impl_(std::make_unique<Impl>(
          std::move(service), std::move(accessGroup)))
{
}

AppleKeychainFailoverStateStore::~AppleKeychainFailoverStateStore() =
    default;

FailoverStateLoadResult AppleKeychainFailoverStateStore::load(
    const FailoverStateContext& context)
{
    return impl_->store_.load(context);
}

FailoverStateSaveResult AppleKeychainFailoverStateStore::save(
    const FailoverStateContext& context,
    const std::uint64_t expectedRevision,
    const PersistedFailoverState& state)
{
    return impl_->store_.save(context, expectedRevision, state);
}

FailoverStateResetDecision
AppleKeychainFailoverStateStore::resetAuthorized(
    const AuthorizedFailoverStateReset& request)
{
    return impl_->store_.resetAuthorized(request);
}

FailoverStatePruneResult AppleKeychainFailoverStateStore::pruneAuthorized(
    const AuthorizedFailoverStatePrune& request)
{
    return impl_->store_.pruneAuthorized(request);
}

} // namespace devour::failover

#endif
