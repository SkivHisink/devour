#include "client/CatalogRefreshStateStore.h"

namespace devour::client {

bool isValidCatalogRefreshState(
    const CatalogRefreshState& state) noexcept
{
    return state.nextAttemptUnixMilliseconds > 0 &&
        state.retryAttempt <= MaximumCatalogRefreshRetryAttempt;
}

const char* catalogRefreshStateStoreErrorCode(
    const CatalogRefreshStateStoreError error) noexcept
{
    switch (error) {
    case CatalogRefreshStateStoreError::None:
        return "none";
    case CatalogRefreshStateStoreError::NotFound:
        return "not_found";
    case CatalogRefreshStateStoreError::InvalidState:
        return "invalid_state";
    case CatalogRefreshStateStoreError::ProtectFailure:
        return "protect_failure";
    case CatalogRefreshStateStoreError::UnprotectFailure:
        return "unprotect_failure";
    case CatalogRefreshStateStoreError::ReadFailure:
        return "read_failure";
    case CatalogRefreshStateStoreError::WriteFailure:
        return "write_failure";
    case CatalogRefreshStateStoreError::LockFailure:
        return "lock_failure";
    }
    return "unknown";
}

} // namespace devour::client
