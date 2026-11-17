#include "agent/AgentEncryptionIdentity.h"

#include "profile/OpenSslCrypto.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

using KeyContextPointer =
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using KeyPointer =
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

[[nodiscard]] std::optional<std::string> deriveKeyId(
    const AgentEncryptionPublicKey& publicKey)
{
    const std::string_view bytes(
        reinterpret_cast<const char*>(publicKey.data()),
        publicKey.size());
    const auto digest = profile::sha256(bytes);
    if (!digest.has_value()) {
        return std::nullopt;
    }

    constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string keyId = "x25519-";
    keyId.reserve(63U);
    for (std::size_t index = 0; index < 28U; ++index) {
        const std::uint8_t byte = (*digest)[index];
        keyId.push_back(Hex[(byte >> 4U) & 0x0fU]);
        keyId.push_back(Hex[byte & 0x0fU]);
    }
    return keyId;
}

[[nodiscard]] std::optional<AgentEncryptionPublicKey>
publicKeyFromPrivate(const std::span<const std::uint8_t> privateKey)
{
    if (privateKey.size() != AgentEncryptionKeyBytes) {
        return std::nullopt;
    }
    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_X25519,
            nullptr,
            privateKey.data(),
            privateKey.size()),
        EVP_PKEY_free);
    if (!key) {
        return std::nullopt;
    }
    AgentEncryptionPublicKey publicKey{};
    std::size_t publicKeySize = publicKey.size();
    if (EVP_PKEY_get_raw_public_key(
            key.get(),
            publicKey.data(),
            &publicKeySize) != 1 ||
        publicKeySize != publicKey.size()) {
        return std::nullopt;
    }
    return publicKey;
}

[[nodiscard]] bool hasNonzeroByte(
    const AgentEncryptionPublicKey& value) noexcept
{
    return std::ranges::any_of(
        value,
        [](const std::uint8_t byte) {
            return byte != 0U;
        });
}

} // namespace

AgentEncryptionIdentityLoad
generateAgentEncryptionIdentity() noexcept
{
    try {
        KeyContextPointer context(
            EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr),
            EVP_PKEY_CTX_free);
        if (!context ||
            EVP_PKEY_keygen_init(context.get()) != 1) {
            return {
                .error =
                    AgentEncryptionIdentityError::
                        GenerationFailure,
            };
        }

        EVP_PKEY* rawKey = nullptr;
        if (EVP_PKEY_keygen(context.get(), &rawKey) != 1 ||
            rawKey == nullptr) {
            return {
                .error =
                    AgentEncryptionIdentityError::
                        GenerationFailure,
            };
        }
        KeyPointer key(rawKey, EVP_PKEY_free);

        AgentEncryptionPublicKey publicKey{};
        std::size_t publicKeySize = publicKey.size();
        std::vector<std::uint8_t> privateKey(
            AgentEncryptionKeyBytes, 0U);
        std::size_t privateKeySize = privateKey.size();
        if (EVP_PKEY_get_raw_public_key(
                key.get(),
                publicKey.data(),
                &publicKeySize) != 1 ||
            EVP_PKEY_get_raw_private_key(
                key.get(),
                privateKey.data(),
                &privateKeySize) != 1 ||
            publicKeySize != publicKey.size() ||
            privateKeySize != privateKey.size()) {
            return {
                .error =
                    AgentEncryptionIdentityError::
                        GenerationFailure,
            };
        }
        auto keyId = deriveKeyId(publicKey);
        if (!keyId.has_value()) {
            return {
                .error =
                    AgentEncryptionIdentityError::
                        GenerationFailure,
            };
        }

        AgentEncryptionIdentityMaterial material{
            .identity =
                AgentEncryptionIdentity{
                    .publicKey = publicKey,
                    .keyId = std::move(*keyId),
                },
            .privateKey =
                profile::SecretBytes(std::move(privateKey)),
        };
        if (!isValidAgentEncryptionIdentityMaterial(material)) {
            return {
                .error =
                    AgentEncryptionIdentityError::
                        GenerationFailure,
            };
        }
        return {
            .material = std::move(material),
            .error = AgentEncryptionIdentityError::None,
        };
    } catch (...) {
        return {
            .error =
                AgentEncryptionIdentityError::GenerationFailure,
        };
    }
}

bool isValidAgentEncryptionIdentity(
    const AgentEncryptionIdentity& identity) noexcept
{
    try {
        const auto expectedKeyId =
            deriveKeyId(identity.publicKey);
        return hasNonzeroByte(identity.publicKey) &&
            expectedKeyId.has_value() &&
            identity.keyId == *expectedKeyId;
    } catch (...) {
        return false;
    }
}

bool isValidAgentEncryptionIdentityMaterial(
    const AgentEncryptionIdentityMaterial& material) noexcept
{
    try {
        const auto derivedPublicKey =
            publicKeyFromPrivate(material.privateKey.bytes());
        return isValidAgentEncryptionIdentity(material.identity) &&
            derivedPublicKey.has_value() &&
            *derivedPublicKey == material.identity.publicKey;
    } catch (...) {
        return false;
    }
}

std::string_view agentEncryptionIdentityErrorCode(
    const AgentEncryptionIdentityError error) noexcept
{
    switch (error) {
    case AgentEncryptionIdentityError::None:
        return "none";
    case AgentEncryptionIdentityError::NotFound:
        return "not_found";
    case AgentEncryptionIdentityError::InvalidRecord:
        return "invalid_record";
    case AgentEncryptionIdentityError::GenerationFailure:
        return "generation_failure";
    case AgentEncryptionIdentityError::ProtectFailure:
        return "protect_failure";
    case AgentEncryptionIdentityError::UnprotectFailure:
        return "unprotect_failure";
    case AgentEncryptionIdentityError::StorageFailure:
        return "storage_failure";
    }
    return "unknown";
}

} // namespace devour::agent
