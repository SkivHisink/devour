#pragma once

#include "profile/SecretBytes.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

inline constexpr std::size_t AgentEncryptionKeyBytes = 32U;

using AgentEncryptionPublicKey =
    std::array<std::uint8_t, AgentEncryptionKeyBytes>;

struct AgentEncryptionIdentity {
    AgentEncryptionPublicKey publicKey{};
    std::string keyId;
};

struct AgentEncryptionIdentityMaterial {
    AgentEncryptionIdentity identity;
    profile::SecretBytes privateKey;
};

enum class AgentEncryptionIdentityError {
    None,
    NotFound,
    InvalidRecord,
    GenerationFailure,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct AgentEncryptionIdentityLoad {
    std::optional<AgentEncryptionIdentityMaterial> material;
    AgentEncryptionIdentityError error{
        AgentEncryptionIdentityError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return material.has_value() &&
            error == AgentEncryptionIdentityError::None;
    }
};

[[nodiscard]] AgentEncryptionIdentityLoad
generateAgentEncryptionIdentity() noexcept;

[[nodiscard]] bool isValidAgentEncryptionIdentity(
    const AgentEncryptionIdentity& identity) noexcept;

[[nodiscard]] bool isValidAgentEncryptionIdentityMaterial(
    const AgentEncryptionIdentityMaterial& material) noexcept;

[[nodiscard]] std::string_view agentEncryptionIdentityErrorCode(
    AgentEncryptionIdentityError error) noexcept;

} // namespace devour::agent
