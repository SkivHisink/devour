#pragma once

#ifdef _WIN32

#include "client/DeviceCredentialStore.h"

#include <filesystem>

namespace devour::client {

class WindowsDpapiDeviceCredentialStore final
    : public IDeviceCredentialStore {
public:
    explicit WindowsDpapiDeviceCredentialStore(
        std::filesystem::path rootDirectory);

    [[nodiscard]] DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) override;
    [[nodiscard]] DeviceCredentialLoad load() override;
    [[nodiscard]] DeviceCredentialClearDecision clearAuthorized(
        const AuthorizedDeviceCredentialClear& request) override;

private:
    [[nodiscard]] std::filesystem::path credentialPath() const;

    std::filesystem::path rootDirectory_;
};

} // namespace devour::client

#endif
