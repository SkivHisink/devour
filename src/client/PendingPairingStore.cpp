#include "client/PendingPairingStore.h"

namespace devour::client {

std::string_view pendingPairingStoreErrorCode(
    const PendingPairingStoreError error) noexcept
{
    switch (error) {
    case PendingPairingStoreError::None:
        return "none";
    case PendingPairingStoreError::NotFound:
        return "not_found";
    case PendingPairingStoreError::InvalidRecord:
        return "invalid_record";
    case PendingPairingStoreError::ProtectFailure:
        return "protect_failure";
    case PendingPairingStoreError::UnprotectFailure:
        return "unprotect_failure";
    case PendingPairingStoreError::StorageFailure:
        return "storage_failure";
    }
    return "unknown";
}

std::string_view pendingPairingClearDecisionCode(
    const PendingPairingClearDecision decision) noexcept
{
    switch (decision) {
    case PendingPairingClearDecision::Cleared:
        return "cleared";
    case PendingPairingClearDecision::NotFound:
        return "not_found";
    case PendingPairingClearDecision::PendingMismatch:
        return "pending_mismatch";
    case PendingPairingClearDecision::Failure:
        return "failure";
    }
    return "unknown";
}

} // namespace devour::client
