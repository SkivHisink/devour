#include "client/AppleKeychainPendingEnrollmentStore.h"

#if defined(__APPLE__)

#include "client/PendingEnrollmentRecordCodec.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {

constexpr std::string_view Account = "pending-enrollment-v1";
constexpr std::size_t MaximumSerializedRecordSize = 64U * 1024U;

[[nodiscard]] std::string bindingFor(
    const std::string_view idempotencyKey,
    const std::string_view challengeId)
{
    std::string binding;
    binding.reserve(idempotencyKey.size() + challengeId.size());
    binding.append(idempotencyKey);
    binding.append(challengeId);
    return binding;
}

[[nodiscard]] std::span<const std::uint8_t> asBytes(
    const std::string_view value) noexcept
{
    return {
        reinterpret_cast<const std::uint8_t*>(value.data()),
        value.size(),
    };
}

[[nodiscard]] PendingEnrollmentStoreError mapSaveError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::None:
        return PendingEnrollmentStoreError::None;
    case apple::AppleKeychainRecordError::InvalidRecord:
        return PendingEnrollmentStoreError::InvalidRecord;
    case apple::AppleKeychainRecordError::AccessDenied:
        return PendingEnrollmentStoreError::ProtectFailure;
    case apple::AppleKeychainRecordError::NotFound:
    case apple::AppleKeychainRecordError::DecodeFailure:
    case apple::AppleKeychainRecordError::Conflict:
    case apple::AppleKeychainRecordError::StorageFailure:
        return PendingEnrollmentStoreError::StorageFailure;
    }
    return PendingEnrollmentStoreError::StorageFailure;
}

[[nodiscard]] PendingEnrollmentLoad mapLoadError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::NotFound:
        return {.error = PendingEnrollmentStoreError::NotFound};
    case apple::AppleKeychainRecordError::AccessDenied:
    case apple::AppleKeychainRecordError::DecodeFailure:
        return {.error = PendingEnrollmentStoreError::UnprotectFailure};
    case apple::AppleKeychainRecordError::InvalidRecord:
        return {.error = PendingEnrollmentStoreError::InvalidRecord};
    case apple::AppleKeychainRecordError::None:
    case apple::AppleKeychainRecordError::Conflict:
    case apple::AppleKeychainRecordError::StorageFailure:
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
    return {.error = PendingEnrollmentStoreError::StorageFailure};
}

} // namespace

AppleKeychainPendingEnrollmentStore::
    AppleKeychainPendingEnrollmentStore(
        std::string service,
        std::string accessGroup)
    : recordStore_(
          std::move(service),
          std::string(Account),
          std::move(accessGroup),
          MaximumSerializedRecordSize)
{
}

PendingEnrollmentStoreError AppleKeychainPendingEnrollmentStore::save(
    const PendingEnrollmentCompletion& pending)
{
    try {
        if (!pending_enrollment_record::isValid(pending)) {
            return PendingEnrollmentStoreError::InvalidRecord;
        }
        auto serialized = pending_enrollment_record::serialize(pending);
        profile::SecretBytes plaintext(std::move(serialized));
        const auto binding =
            bindingFor(pending.idempotencyKey, pending.challengeId);
        return mapSaveError(
            recordStore_.save(plaintext.bytes(), asBytes(binding)));
    } catch (...) {
        return PendingEnrollmentStoreError::StorageFailure;
    }
}

PendingEnrollmentLoad AppleKeychainPendingEnrollmentStore::load()
{
    try {
        auto loaded = recordStore_.load();
        if (!loaded.loaded()) {
            return mapLoadError(loaded.error);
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
AppleKeychainPendingEnrollmentStore::clear()
{
    const auto result = recordStore_.remove();
    if (result == apple::AppleKeychainRecordError::None) {
        return PendingEnrollmentClearDecision::Cleared;
    }
    if (result == apple::AppleKeychainRecordError::NotFound) {
        return PendingEnrollmentClearDecision::NotFound;
    }
    return PendingEnrollmentClearDecision::Failure;
}

PendingEnrollmentResetDecision
AppleKeychainPendingEnrollmentStore::resetAuthorized(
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
            loaded.pending->challengeId !=
                request.expectedChallengeId) {
            return PendingEnrollmentResetDecision::PendingMismatch;
        }

        const auto binding = bindingFor(
            request.expectedIdempotencyKey,
            request.expectedChallengeId);
        // Binding the delete to both identifiers protects a replacement that
        // wins the race between load and delete.
        const auto result =
            recordStore_.removeIfBindingMatches(asBytes(binding));
        if (result == apple::AppleKeychainRecordError::None) {
            return PendingEnrollmentResetDecision::Reset;
        }
        if (result == apple::AppleKeychainRecordError::NotFound) {
            return PendingEnrollmentResetDecision::NotFound;
        }
        return PendingEnrollmentResetDecision::Failure;
    } catch (...) {
        return PendingEnrollmentResetDecision::Failure;
    }
}

} // namespace devour::client

#endif
