#include "client/AppleKeychainDeviceCredentialStore.h"

#if defined(__APPLE__)

#include "client/DeviceCredentialRecordCodec.h"
#include "profile/SecretBytes.h"
#include "profile/StorageSupport.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {

constexpr std::string_view Account = "device-credentials-v1";
constexpr std::size_t MaximumSerializedRecordSize = 64U * 1024U;

[[nodiscard]] std::span<const std::uint8_t> asBytes(
    const std::string_view value) noexcept
{
    return {
        reinterpret_cast<const std::uint8_t*>(value.data()),
        value.size(),
    };
}

[[nodiscard]] DeviceCredentialStoreError mapSaveError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::None:
        return DeviceCredentialStoreError::None;
    case apple::AppleKeychainRecordError::InvalidRecord:
        return DeviceCredentialStoreError::InvalidRecord;
    case apple::AppleKeychainRecordError::AccessDenied:
        return DeviceCredentialStoreError::ProtectFailure;
    case apple::AppleKeychainRecordError::NotFound:
    case apple::AppleKeychainRecordError::DecodeFailure:
    case apple::AppleKeychainRecordError::Conflict:
    case apple::AppleKeychainRecordError::StorageFailure:
        return DeviceCredentialStoreError::StorageFailure;
    }
    return DeviceCredentialStoreError::StorageFailure;
}

[[nodiscard]] DeviceCredentialLoad mapLoadError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::NotFound:
        return {.error = DeviceCredentialStoreError::NotFound};
    case apple::AppleKeychainRecordError::AccessDenied:
    case apple::AppleKeychainRecordError::DecodeFailure:
        return {.error = DeviceCredentialStoreError::UnprotectFailure};
    case apple::AppleKeychainRecordError::InvalidRecord:
        return {.error = DeviceCredentialStoreError::InvalidRecord};
    case apple::AppleKeychainRecordError::None:
    case apple::AppleKeychainRecordError::Conflict:
    case apple::AppleKeychainRecordError::StorageFailure:
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
    return {.error = DeviceCredentialStoreError::StorageFailure};
}

} // namespace

AppleKeychainDeviceCredentialStore::AppleKeychainDeviceCredentialStore(
    std::string service,
    std::string accessGroup)
    : recordStore_(
          std::move(service),
          std::string(Account),
          std::move(accessGroup),
          MaximumSerializedRecordSize)
{
}

DeviceCredentialStoreError AppleKeychainDeviceCredentialStore::save(
    const EnrolledDeviceCredentials& credentials)
{
    try {
        if (!credential_record::isValid(credentials)) {
            return DeviceCredentialStoreError::InvalidRecord;
        }
        auto serialized = credential_record::serialize(credentials);
        profile::SecretBytes plaintext(std::move(serialized));
        return mapSaveError(recordStore_.save(
            plaintext.bytes(), asBytes(credentials.deviceId)));
    } catch (...) {
        return DeviceCredentialStoreError::StorageFailure;
    }
}

DeviceCredentialLoad AppleKeychainDeviceCredentialStore::load()
{
    try {
        auto loaded = recordStore_.load();
        if (!loaded.loaded()) {
            return mapLoadError(loaded.error);
        }
        auto credentials = credential_record::parse(loaded.record.bytes());
        if (!credentials) {
            return {.error = DeviceCredentialStoreError::InvalidRecord};
        }
        return {
            .credentials = std::move(credentials),
            .error = DeviceCredentialStoreError::None,
        };
    } catch (...) {
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
}

DeviceCredentialClearDecision
AppleKeychainDeviceCredentialStore::clearAuthorized(
    const AuthorizedDeviceCredentialClear& request)
{
    try {
        if (!profile::storage::isCanonicalUuid(
                request.expectedDeviceId) ||
            !credential_record::isValidLifecycleOperationId(
                request.lifecycleOperationId)) {
            return DeviceCredentialClearDecision::InvalidRequest;
        }
        auto loaded = load();
        if (loaded.error == DeviceCredentialStoreError::NotFound) {
            return DeviceCredentialClearDecision::NotFound;
        }
        if (!loaded.loaded()) {
            return DeviceCredentialClearDecision::Failure;
        }
        if (loaded.credentials->deviceId != request.expectedDeviceId) {
            return DeviceCredentialClearDecision::DeviceMismatch;
        }

        // The binding is part of the delete query, so a replacement written
        // after load for another device cannot be removed by this operation.
        const auto result = recordStore_.removeIfBindingMatches(
            asBytes(request.expectedDeviceId));
        if (result == apple::AppleKeychainRecordError::None) {
            return DeviceCredentialClearDecision::Cleared;
        }
        if (result == apple::AppleKeychainRecordError::NotFound) {
            return DeviceCredentialClearDecision::NotFound;
        }
        return DeviceCredentialClearDecision::Failure;
    } catch (...) {
        return DeviceCredentialClearDecision::Failure;
    }
}

} // namespace devour::client

#endif
