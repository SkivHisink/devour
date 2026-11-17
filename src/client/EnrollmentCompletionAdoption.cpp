#include "client/EnrollmentCompletionAdoption.h"

#include "profile/StorageSupport.h"

#include <algorithm>
#include <cstdint>
#include <ranges>

namespace devour::client {
namespace {

[[nodiscard]] bool isFutureWithin(
    const std::int64_t now,
    const std::int64_t value,
    const std::int64_t maximumDelta) noexcept
{
    return value > now && maximumDelta >= 0 && value - now <= maximumDelta;
}

[[nodiscard]] bool isPastWithin(
    const std::int64_t now,
    const std::int64_t value,
    const std::int64_t maximumDelta) noexcept
{
    return value <= now && maximumDelta >= 0 && now - value <= maximumDelta;
}

[[nodiscard]] bool isValidOpaqueSecret(
    const profile::SecretBytes& secret,
    const std::size_t maximumSize) noexcept
{
    return secret.size() >= 32U && secret.size() <= maximumSize &&
        std::ranges::all_of(secret.bytes(), [](const std::uint8_t byte) {
            return byte >= 0x23U && byte <= 0x7eU;
        });
}

[[nodiscard]] bool isValidKeyId(const std::string_view value) noexcept
{
    return value.size() >= 16U && value.size() <= 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '.' || character == '_' || character == '-';
        });
}

} // namespace

EnrollmentCompletionAdoptionResult adoptEnrollmentCompletion(
    DeviceIdentityMaterial identity,
    EnrollmentCompletion completion,
    const std::int64_t nowUnixSeconds,
    const std::int64_t maximumAccessTokenLifetimeSeconds,
    const std::int64_t recentlyExpiredAccessTokenWindowSeconds,
    IDeviceCredentialStore& credentialStore,
    IProfileLifecycle& profileLifecycle)
{
    const auto localExpiry = localSessionAccessExpiry(completion.session,
        nowUnixSeconds, maximumAccessTokenLifetimeSeconds);
    if (!localExpiry) return {.error = EnrollmentCompletionAdoptionError::InvalidCompletion};
    completion.session.accessExpiresAtUnixSeconds = *localExpiry;
    const bool accessTokenUsable = isFutureWithin(
        nowUnixSeconds,
        completion.session.accessExpiresAtUnixSeconds,
        maximumAccessTokenLifetimeSeconds);
    const bool accessTokenRecentlyExpired = isPastWithin(
        nowUnixSeconds,
        completion.session.accessExpiresAtUnixSeconds,
        recentlyExpiredAccessTokenWindowSeconds);
    if (!profile::storage::isCanonicalUuid(completion.deviceId) ||
        !profile::storage::isCanonicalUuid(completion.profileId) ||
        !profile::storage::isCanonicalUuid(
            completion.session.refreshFamilyId) ||
        !isValidKeyId(completion.encryptionKeyId) ||
        completion.encryptionKeyId != identity.encryptionKeyId ||
        !isValidOpaqueSecret(completion.session.accessToken, 4096U) ||
        !isValidOpaqueSecret(
            completion.session.refreshCredential, 2048U) ||
        (!accessTokenUsable && !accessTokenRecentlyExpired) ||
        completion.signedManifest.empty()) {
        return {.error = EnrollmentCompletionAdoptionError::InvalidCompletion};
    }

    EnrolledDeviceCredentials credentials{
        .identity = std::move(identity),
        .deviceId = completion.deviceId,
        .profileId = completion.profileId,
        .refreshFamilyId = completion.session.refreshFamilyId,
        .refreshCredential =
            std::move(completion.session.refreshCredential),
    };
    const auto storeError = credentialStore.save(credentials);
    if (storeError != DeviceCredentialStoreError::None) {
        return {
            .error =
                EnrollmentCompletionAdoptionError::CredentialStoreFailure,
            .credentialStoreError = storeError,
        };
    }

    auto installed = profileLifecycle.install(
        credentials.deviceId,
        credentials.profileId,
        credentials.identity.encryptionKeyId,
        completion.signedManifest);
    if (!installed.accepted()) {
        return {
            .error = EnrollmentCompletionAdoptionError::ProfileFailure,
            .profileError = installed.error,
        };
    }

    return {
        .manifest = std::move(installed.manifest),
        .accessToken = std::move(completion.session.accessToken),
        .accessExpiresAtUnixSeconds =
            completion.session.accessExpiresAtUnixSeconds,
        .accessTokenUsable = accessTokenUsable,
    };
}

std::string_view enrollmentCompletionAdoptionErrorCode(
    const EnrollmentCompletionAdoptionError error) noexcept
{
    switch (error) {
    case EnrollmentCompletionAdoptionError::None:
        return "none";
    case EnrollmentCompletionAdoptionError::InvalidCompletion:
        return "invalid_completion";
    case EnrollmentCompletionAdoptionError::CredentialStoreFailure:
        return "credential_store_failure";
    case EnrollmentCompletionAdoptionError::ProfileFailure:
        return "profile_failure";
    }
    return "unknown";
}

} // namespace devour::client
