#include "client/AppleKeychainClientControlOperationJournal.h"

#if defined(__APPLE__)

#include "client/ClientControlOperationAtomicJournal.h"
#include "client/apple/AppleKeychainRecordStore.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {

constexpr std::string_view Account = "client-control-operation-v1";
constexpr std::size_t MaximumSerializedRecordSize = 16U * 1024U;

[[nodiscard]] ClientControlOperationRecordBackendError mapLoadError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::None:
        return ClientControlOperationRecordBackendError::None;
    case apple::AppleKeychainRecordError::NotFound:
        return ClientControlOperationRecordBackendError::NotFound;
    case apple::AppleKeychainRecordError::AccessDenied:
    case apple::AppleKeychainRecordError::DecodeFailure:
        return ClientControlOperationRecordBackendError::UnprotectFailure;
    case apple::AppleKeychainRecordError::InvalidRecord:
        return ClientControlOperationRecordBackendError::InvalidRecord;
    case apple::AppleKeychainRecordError::Conflict:
        return ClientControlOperationRecordBackendError::Conflict;
    case apple::AppleKeychainRecordError::StorageFailure:
        return ClientControlOperationRecordBackendError::StorageFailure;
    }
    return ClientControlOperationRecordBackendError::StorageFailure;
}

[[nodiscard]] ClientControlOperationRecordBackendError mapWriteError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::None:
        return ClientControlOperationRecordBackendError::None;
    case apple::AppleKeychainRecordError::NotFound:
        return ClientControlOperationRecordBackendError::NotFound;
    case apple::AppleKeychainRecordError::Conflict:
        return ClientControlOperationRecordBackendError::Conflict;
    case apple::AppleKeychainRecordError::InvalidRecord:
        return ClientControlOperationRecordBackendError::InvalidRecord;
    case apple::AppleKeychainRecordError::AccessDenied:
        return ClientControlOperationRecordBackendError::ProtectFailure;
    case apple::AppleKeychainRecordError::DecodeFailure:
    case apple::AppleKeychainRecordError::StorageFailure:
        return ClientControlOperationRecordBackendError::StorageFailure;
    }
    return ClientControlOperationRecordBackendError::StorageFailure;
}

class AppleClientControlOperationRecordBackend final
    : public IClientControlOperationRecordBackend {
public:
    AppleClientControlOperationRecordBackend(
        std::string service,
        std::string accessGroup)
        : recordStore_(
              std::move(service),
              std::string(Account),
              std::move(accessGroup),
              MaximumSerializedRecordSize)
    {
    }

    [[nodiscard]] ClientControlOperationRecordBackendLoad load() override
    {
        auto loaded = recordStore_.load();
        if (!loaded.loaded()) {
            return {.error = mapLoadError(loaded.error)};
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
        return mapWriteError(recordStore_.addIfAbsent(record, binding));
    }

    [[nodiscard]] ClientControlOperationRecordBackendError
    replaceIfBindingMatches(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        return mapWriteError(recordStore_.replaceIfBindingMatches(
            record, expectedBinding, replacementBinding));
    }

    [[nodiscard]] ClientControlOperationRecordBackendError
    removeIfBindingMatches(
        const std::span<const std::uint8_t> binding) override
    {
        const auto result = recordStore_.removeIfBindingMatches(binding);
        // An item that vanished or changed binding lost this CAS race. The
        // portable journal reloads it before deciding NotFound or mismatch.
        return result == apple::AppleKeychainRecordError::NotFound
            ? ClientControlOperationRecordBackendError::Conflict
            : mapWriteError(result);
    }

private:
    apple::AppleKeychainRecordStore recordStore_;
};

} // namespace

class AppleKeychainClientControlOperationJournal::Impl final {
public:
    Impl(std::string service, std::string accessGroup)
        : backend_(std::move(service), std::move(accessGroup)),
          journal_(backend_)
    {
    }

    AppleClientControlOperationRecordBackend backend_;
    ClientControlOperationAtomicJournal journal_;
};

AppleKeychainClientControlOperationJournal::
    AppleKeychainClientControlOperationJournal(
        std::string service,
        std::string accessGroup)
    : impl_(std::make_unique<Impl>(
          std::move(service), std::move(accessGroup)))
{
}

AppleKeychainClientControlOperationJournal::
    ~AppleKeychainClientControlOperationJournal() = default;

ClientControlOperationJournalError
AppleKeychainClientControlOperationJournal::replaceForContinuation(
    const ClientControlOperationRecord& expected,
    const ClientControlOperationRecord& replacement)
{
    return impl_->journal_.replaceForContinuation(expected, replacement);
}

ClientControlOperationJournalError
AppleKeychainClientControlOperationJournal::prepare(
    const ClientControlOperationRecord& record)
{
    return impl_->journal_.prepare(record);
}

ClientControlOperationJournalError
AppleKeychainClientControlOperationJournal::markRefreshApplied(
    const std::string_view idempotencyKey,
    const SessionTokens& response)
{
    return impl_->journal_.markRefreshApplied(idempotencyKey, response);
}

ClientControlOperationJournalError
AppleKeychainClientControlOperationJournal::markMutationApplied(
    const std::string_view idempotencyKey,
    const std::string_view lifecycleOperationId)
{
    return impl_->journal_.markMutationApplied(
        idempotencyKey, lifecycleOperationId);
}

ClientControlOperationLoad
AppleKeychainClientControlOperationJournal::load()
{
    return impl_->journal_.load();
}

ClientControlOperationJournalError
AppleKeychainClientControlOperationJournal::clear(
    const std::string_view idempotencyKey)
{
    return impl_->journal_.clear(idempotencyKey);
}

ClientControlOperationResetDecision
AppleKeychainClientControlOperationJournal::resetAuthorized(
    const AuthorizedClientControlOperationReset& request)
{
    return impl_->journal_.resetAuthorized(request);
}

} // namespace devour::client

#endif
