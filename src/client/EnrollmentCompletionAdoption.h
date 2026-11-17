#pragma once

#include "client/ClientApi.h"
#include "client/DeviceCredentialStore.h"
#include "client/ProfileLifecycle.h"

#include <cstdint>
#include <optional>

namespace devour::client {

enum class EnrollmentCompletionAdoptionError {
    None,
    InvalidCompletion,
    CredentialStoreFailure,
    ProfileFailure,
};

struct EnrollmentCompletionAdoptionResult {
    std::optional<profile::ProfileManifest> manifest;
    EnrollmentCompletionAdoptionError error{
        EnrollmentCompletionAdoptionError::None};
    DeviceCredentialStoreError credentialStoreError{
        DeviceCredentialStoreError::None};
    ProfileLifecycleError profileError{ProfileLifecycleError::None};
    profile::SecretBytes accessToken;
    std::int64_t accessExpiresAtUnixSeconds{0};
    bool accessTokenUsable{false};

    [[nodiscard]] bool adopted() const noexcept
    {
        return manifest.has_value() &&
            error == EnrollmentCompletionAdoptionError::None;
    }
};

[[nodiscard]] EnrollmentCompletionAdoptionResult adoptEnrollmentCompletion(
    DeviceIdentityMaterial identity,
    EnrollmentCompletion completion,
    std::int64_t nowUnixSeconds,
    std::int64_t maximumAccessTokenLifetimeSeconds,
    std::int64_t recentlyExpiredAccessTokenWindowSeconds,
    IDeviceCredentialStore& credentialStore,
    IProfileLifecycle& profileLifecycle);

[[nodiscard]] std::string_view enrollmentCompletionAdoptionErrorCode(
    EnrollmentCompletionAdoptionError error) noexcept;

} // namespace devour::client
