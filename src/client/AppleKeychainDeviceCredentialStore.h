#pragma once

#if defined(__APPLE__)

#include "client/DeviceCredentialStore.h"
#include "client/apple/AppleKeychainRecordStore.h"

#include <string>

namespace devour::client {

// Stores the complete versioned credential record in one data-protection
// keychain item. An access group is required when the app and a Network
// Extension must share the item; it must match signed entitlements.
class AppleKeychainDeviceCredentialStore final
    : public IDeviceCredentialStore {
public:
    explicit AppleKeychainDeviceCredentialStore(
        std::string service,
        std::string accessGroup = {});

    [[nodiscard]] DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) override;
    [[nodiscard]] DeviceCredentialLoad load() override;
    [[nodiscard]] DeviceCredentialClearDecision clearAuthorized(
        const AuthorizedDeviceCredentialClear& request) override;

private:
    apple::AppleKeychainRecordStore recordStore_;
};

} // namespace devour::client

#endif
