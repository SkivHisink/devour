#include "client/ClientControlOperationJournal.h"

#include "profile/StorageSupport.h"

#include <algorithm>
#include <string_view>

namespace devour::client {
namespace {

bool isValidKeyId(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '-' || character == '_' ||
                character == '.';
        });
}

bool isCanonicalUuidV4(const std::string_view value) noexcept
{
    if (!profile::storage::isCanonicalUuid(value) ||
        value[14U] != '4') {
        return false;
    }
    const char variant = value[19U];
    return variant == '8' || variant == '9' ||
        variant == 'a' || variant == 'A' ||
        variant == 'b' || variant == 'B';
}

bool isNonzeroPublicKey(const DevicePublicKey& key) noexcept
{
    return std::ranges::any_of(
        key, [](const std::uint8_t byte) { return byte != 0U; });
}

bool isValidSecret(
    const profile::SecretBytes& secret,
    const std::size_t maximumSize) noexcept
{
    return secret.size() >= 32U && secret.size() <= maximumSize;
}

bool isValidReconcileReason(const ReconcileReason reason) noexcept
{
    switch (reason) {
    case ReconcileReason::MissingCandidate:
    case ReconcileReason::CredentialRotation:
    case ReconcileReason::CacheRecovery:
    case ReconcileReason::ManualRepair:
        return true;
    }
    return false;
}

bool hasNoRefreshOutcome(
    const ClientControlOperationRecord& record) noexcept
{
    return record.responseAccessToken.size() == 0U &&
        record.responseAccessExpiresAtUnixSeconds == 0 &&
        record.responseRefreshCredential.size() == 0U &&
        record.responseRefreshFamilyId.empty();
}

} // namespace

bool isValidClientControlOperationRecord(
    const ClientControlOperationRecord& record) noexcept
{
    if (!isCanonicalUuidV4(record.idempotencyKey) ||
        !profile::storage::isCanonicalUuid(record.deviceId) ||
        !profile::storage::isCanonicalUuid(record.profileId) ||
        !profile::storage::isCanonicalUuid(record.refreshFamilyId) ||
        !isNonzeroPublicKey(record.signingPublicKey) ||
        !isValidKeyId(record.encryptionKeyId) ||
        !isValidReconcileReason(record.reconcileReason) ||
        record.retryUntilUnixSeconds <= 0) {
        return false;
    }

    const bool prepared =
        record.phase == ClientControlOperationPhase::Prepared;
    const bool applied =
        record.phase == ClientControlOperationPhase::Applied;
    if (!prepared && !applied) {
        return false;
    }

    if (record.continuation) {
        const auto& continuation = *record.continuation;
        if (record.operation != ClientControlOperation::RefreshSession ||
            (continuation.operation != ClientControlOperation::ReconcileProfile &&
                continuation.operation != ClientControlOperation::RevokeDevice) ||
            !isCanonicalUuidV4(continuation.idempotencyKey) ||
            continuation.idempotencyKey == record.idempotencyKey ||
            !isValidReconcileReason(continuation.reconcileReason) ||
            continuation.retryUntilUnixSeconds <= 0 ||
            (continuation.operation == ClientControlOperation::RevokeDevice &&
                continuation.lastAcceptedVersion != 0U)) {
            return false;
        }
    }

    switch (record.operation) {
    case ClientControlOperation::RefreshSession:
        if (!isValidSecret(record.requestCredential, 2048U) ||
            record.requestCredentialExpiresAtUnixSeconds != 0 ||
            record.lastAcceptedVersion != 0U ||
            !record.lifecycleOperationId.empty()) {
            return false;
        }
        if (prepared) {
            return hasNoRefreshOutcome(record);
        }
        return isValidSecret(record.responseAccessToken, 4096U) &&
            record.responseAccessExpiresAtUnixSeconds > 0 &&
            isValidSecret(
                record.responseRefreshCredential, 2048U) &&
            record.responseRefreshFamilyId ==
                record.refreshFamilyId;

    case ClientControlOperation::ReconcileProfile:
        if (!isValidSecret(record.requestCredential, 4096U) ||
            record.requestCredentialExpiresAtUnixSeconds <= 0 ||
            !hasNoRefreshOutcome(record)) {
            return false;
        }
        return prepared
            ? record.lifecycleOperationId.empty()
            : profile::storage::isCanonicalUuid(
                  record.lifecycleOperationId);

    case ClientControlOperation::RevokeDevice:
        if (!isValidSecret(record.requestCredential, 4096U) ||
            record.requestCredentialExpiresAtUnixSeconds <= 0 ||
            record.lastAcceptedVersion != 0U ||
            !hasNoRefreshOutcome(record)) {
            return false;
        }
        return prepared
            ? record.lifecycleOperationId.empty()
            : profile::storage::isCanonicalUuid(
                  record.lifecycleOperationId);
    }
    return false;
}

std::string_view clientControlOperationCode(
    const ClientControlOperation operation) noexcept
{
    switch (operation) {
    case ClientControlOperation::RefreshSession:
        return "refresh_session";
    case ClientControlOperation::ReconcileProfile:
        return "reconcile_profile";
    case ClientControlOperation::RevokeDevice:
        return "revoke_device";
    }
    return "unknown";
}

std::string_view clientControlOperationPhaseCode(
    const ClientControlOperationPhase phase) noexcept
{
    switch (phase) {
    case ClientControlOperationPhase::Prepared:
        return "prepared";
    case ClientControlOperationPhase::Applied:
        return "applied";
    }
    return "unknown";
}

std::string_view clientControlOperationJournalErrorCode(
    const ClientControlOperationJournalError error) noexcept
{
    switch (error) {
    case ClientControlOperationJournalError::None:
        return "none";
    case ClientControlOperationJournalError::NotFound:
        return "not_found";
    case ClientControlOperationJournalError::InvalidRecord:
        return "invalid_record";
    case ClientControlOperationJournalError::ProtectFailure:
        return "protect_failure";
    case ClientControlOperationJournalError::UnprotectFailure:
        return "unprotect_failure";
    case ClientControlOperationJournalError::StorageFailure:
        return "storage_failure";
    case ClientControlOperationJournalError::Conflict:
        return "conflict";
    case ClientControlOperationJournalError::InvalidTransition:
        return "invalid_transition";
    case ClientControlOperationJournalError::OperationMismatch:
        return "operation_mismatch";
    }
    return "unknown";
}

std::string_view clientControlOperationResetDecisionCode(
    const ClientControlOperationResetDecision decision) noexcept
{
    switch (decision) {
    case ClientControlOperationResetDecision::Reset:
        return "reset";
    case ClientControlOperationResetDecision::NotFound:
        return "not_found";
    case ClientControlOperationResetDecision::InvalidRequest:
        return "invalid_request";
    case ClientControlOperationResetDecision::OperationMismatch:
        return "operation_mismatch";
    case ClientControlOperationResetDecision::Failure:
        return "failure";
    }
    return "unknown";
}

} // namespace devour::client
