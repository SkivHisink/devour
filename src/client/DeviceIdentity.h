#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "profile/SecretBytes.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

using DevicePublicKey = std::array<std::uint8_t, 32>;

enum class DeviceIdentityError {
    None,
    KeyGenerationFailure,
    KeyExportFailure,
    DigestFailure,
};

enum class DeviceEncryptionKeyOwner {
    Client,
    LocalAgent,
};

struct DeviceIdentityMaterial {
    DevicePublicKey signingPublicKey{};
    profile::SecretBytes signingPrivateKey;
    DevicePublicKey encryptionPublicKey{};
    profile::SecretBytes encryptionPrivateKey;
    DeviceEncryptionKeyOwner encryptionKeyOwner{
        DeviceEncryptionKeyOwner::Client};
    std::string encryptionKeyId;
};

struct DeviceIdentityGeneration {
    std::optional<DeviceIdentityMaterial> identity;
    DeviceIdentityError error{DeviceIdentityError::None};

    [[nodiscard]] bool generated() const noexcept
    {
        return identity.has_value() &&
            error == DeviceIdentityError::None;
    }
};

[[nodiscard]] DeviceIdentityGeneration generateDeviceIdentity() noexcept;

[[nodiscard]] DeviceIdentityGeneration generateDeviceIdentityForAgent(
    const agent::AgentEncryptionIdentity& agentIdentity) noexcept;

[[nodiscard]] bool isValidDeviceIdentityMaterial(
    const DeviceIdentityMaterial& identity) noexcept;

[[nodiscard]] std::string_view deviceIdentityErrorCode(
    DeviceIdentityError error) noexcept;

} // namespace devour::client
