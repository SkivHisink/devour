#include "client/PendingEnrollmentStore.h"

namespace devour::client {

std::string_view pendingEnrollmentStoreErrorCode(
    const PendingEnrollmentStoreError error) noexcept
{
    switch (error) {
    case PendingEnrollmentStoreError::None:
        return "none";
    case PendingEnrollmentStoreError::NotFound:
        return "not_found";
    case PendingEnrollmentStoreError::InvalidRecord:
        return "invalid_record";
    case PendingEnrollmentStoreError::ProtectFailure:
        return "protect_failure";
    case PendingEnrollmentStoreError::UnprotectFailure:
        return "unprotect_failure";
    case PendingEnrollmentStoreError::StorageFailure:
        return "storage_failure";
    }
    return "unknown";
}

std::string_view pendingEnrollmentClearDecisionCode(
    const PendingEnrollmentClearDecision decision) noexcept
{
    switch (decision) {
    case PendingEnrollmentClearDecision::Cleared:
        return "cleared";
    case PendingEnrollmentClearDecision::NotFound:
        return "not_found";
    case PendingEnrollmentClearDecision::Failure:
        return "failure";
    }
    return "unknown";
}

std::string_view pendingEnrollmentResetDecisionCode(
    const PendingEnrollmentResetDecision decision) noexcept
{
    switch (decision) {
    case PendingEnrollmentResetDecision::Reset:
        return "reset";
    case PendingEnrollmentResetDecision::NotFound:
        return "not_found";
    case PendingEnrollmentResetDecision::InvalidRequest:
        return "invalid_request";
    case PendingEnrollmentResetDecision::PendingMismatch:
        return "pending_mismatch";
    case PendingEnrollmentResetDecision::Failure:
        return "failure";
    }
    return "unknown";
}

} // namespace devour::client
