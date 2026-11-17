#pragma once

#include "client/DeviceIdentity.h"
#include "profile/SecretBytes.h"

#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

struct EnrolledDeviceCredentials {
    DeviceIdentityMaterial identity;
    std::string deviceId;
    std::string profileId;
    std::string refreshFamilyId;
    profile::SecretBytes refreshCredential;
};

enum class DeviceCredentialStoreError {
    None,
    NotFound,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct DeviceCredentialLoad {
    std::optional<EnrolledDeviceCredentials> credentials;
    DeviceCredentialStoreError error{DeviceCredentialStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return credentials.has_value() &&
            error == DeviceCredentialStoreError::None;
    }
};

enum class DeviceCredentialClearDecision {
    Cleared,
    NotFound,
    InvalidRequest,
    DeviceMismatch,
    Failure,
};

struct AuthorizedDeviceCredentialClear {
    std::string expectedDeviceId;
    std::string lifecycleOperationId;
};

class IDeviceCredentialStore {
public:
    [[nodiscard]] virtual DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) = 0;
    [[nodiscard]] virtual DeviceCredentialLoad load() = 0;
    [[nodiscard]] virtual DeviceCredentialClearDecision clearAuthorized(
        const AuthorizedDeviceCredentialClear& request) = 0;
    virtual ~IDeviceCredentialStore() = default;
};

[[nodiscard]] std::string_view deviceCredentialStoreErrorCode(
    DeviceCredentialStoreError error) noexcept;

[[nodiscard]] std::string_view deviceCredentialClearDecisionCode(
    DeviceCredentialClearDecision decision) noexcept;

} // namespace devour::client
