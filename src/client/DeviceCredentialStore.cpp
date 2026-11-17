#include "client/DeviceCredentialStore.h"

namespace devour::client {

std::string_view deviceCredentialStoreErrorCode(
    const DeviceCredentialStoreError error) noexcept
{
    switch (error) {
    case DeviceCredentialStoreError::None:
        return "none";
    case DeviceCredentialStoreError::NotFound:
        return "not_found";
    case DeviceCredentialStoreError::InvalidRecord:
        return "invalid_record";
    case DeviceCredentialStoreError::ProtectFailure:
        return "protect_failure";
    case DeviceCredentialStoreError::UnprotectFailure:
        return "unprotect_failure";
    case DeviceCredentialStoreError::StorageFailure:
        return "storage_failure";
    }
    return "unknown";
}

std::string_view deviceCredentialClearDecisionCode(
    const DeviceCredentialClearDecision decision) noexcept
{
    switch (decision) {
    case DeviceCredentialClearDecision::Cleared:
        return "cleared";
    case DeviceCredentialClearDecision::NotFound:
        return "not_found";
    case DeviceCredentialClearDecision::InvalidRequest:
        return "invalid_request";
    case DeviceCredentialClearDecision::DeviceMismatch:
        return "device_mismatch";
    case DeviceCredentialClearDecision::Failure:
        return "failure";
    }
    return "unknown";
}

} // namespace devour::client
