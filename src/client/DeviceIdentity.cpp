#include "client/DeviceIdentity.h"

#include "profile/OpenSslCrypto.h"

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace devour::client {
namespace {

using KeyContextPointer =
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using KeyPointer =
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

struct GeneratedKeyPair {
    DevicePublicKey publicKey{};
    profile::SecretBytes privateKey;
};

std::optional<GeneratedKeyPair> generateRawKeyPair(const int keyType)
{
    KeyContextPointer context(
        EVP_PKEY_CTX_new_id(keyType, nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1) {
        return std::nullopt;
    }

    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(context.get(), &rawKey) != 1 ||
        rawKey == nullptr) {
        return std::nullopt;
    }
    KeyPointer key(rawKey, EVP_PKEY_free);

    DevicePublicKey publicKey{};
    std::size_t publicKeySize = publicKey.size();
    std::vector<std::uint8_t> privateKey(32U, 0U);
    std::size_t privateKeySize = privateKey.size();
    if (EVP_PKEY_get_raw_public_key(
            key.get(), publicKey.data(), &publicKeySize) != 1 ||
        EVP_PKEY_get_raw_private_key(
            key.get(), privateKey.data(), &privateKeySize) != 1 ||
        publicKeySize != publicKey.size() ||
        privateKeySize != privateKey.size()) {
        return std::nullopt;
    }
    return GeneratedKeyPair{
        .publicKey = publicKey,
        .privateKey = profile::SecretBytes(std::move(privateKey)),
    };
}

std::optional<std::string> deriveEncryptionKeyId(
    const DevicePublicKey& publicKey)
{
    const std::string_view bytes(
        reinterpret_cast<const char*>(publicKey.data()), publicKey.size());
    const auto digest = profile::sha256(bytes);
    if (!digest) {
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

[[nodiscard]] bool keyPairMatches(
    const int keyType,
    const profile::SecretBytes& privateKey,
    const DevicePublicKey& expectedPublicKey)
{
    if (privateKey.size() != 32U) {
        return false;
    }
    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            keyType,
            nullptr,
            privateKey.bytes().data(),
            privateKey.size()),
        EVP_PKEY_free);
    if (!key) {
        return false;
    }
    DevicePublicKey publicKey{};
    std::size_t publicKeySize = publicKey.size();
    return EVP_PKEY_get_raw_public_key(
               key.get(),
               publicKey.data(),
               &publicKeySize) == 1 &&
        publicKeySize == publicKey.size() &&
        publicKey == expectedPublicKey;
}

} // namespace

DeviceIdentityGeneration generateDeviceIdentity() noexcept
{
    try {
        auto signing = generateRawKeyPair(EVP_PKEY_ED25519);
        auto encryption = generateRawKeyPair(EVP_PKEY_X25519);
        if (!signing || !encryption) {
            return {.error = DeviceIdentityError::KeyGenerationFailure};
        }
        auto encryptionKeyId =
            deriveEncryptionKeyId(encryption->publicKey);
        if (!encryptionKeyId) {
            return {.error = DeviceIdentityError::DigestFailure};
        }

        return {
            .identity = DeviceIdentityMaterial{
                .signingPublicKey = signing->publicKey,
                .signingPrivateKey = std::move(signing->privateKey),
                .encryptionPublicKey = encryption->publicKey,
                .encryptionPrivateKey =
                    std::move(encryption->privateKey),
                .encryptionKeyId = std::move(*encryptionKeyId),
            },
            .error = DeviceIdentityError::None,
        };
    } catch (...) {
        return {.error = DeviceIdentityError::KeyExportFailure};
    }
}

DeviceIdentityGeneration generateDeviceIdentityForAgent(
    const agent::AgentEncryptionIdentity& agentIdentity) noexcept
{
    try {
        if (!agent::isValidAgentEncryptionIdentity(
                agentIdentity)) {
            return {
                .error =
                    DeviceIdentityError::KeyExportFailure,
            };
        }
        auto signing = generateRawKeyPair(EVP_PKEY_ED25519);
        if (!signing.has_value()) {
            return {
                .error =
                    DeviceIdentityError::KeyGenerationFailure,
            };
        }
        DeviceIdentityMaterial identity{
            .signingPublicKey = signing->publicKey,
            .signingPrivateKey =
                std::move(signing->privateKey),
            .encryptionPublicKey =
                agentIdentity.publicKey,
            .encryptionPrivateKey = {},
            .encryptionKeyOwner =
                DeviceEncryptionKeyOwner::LocalAgent,
            .encryptionKeyId = agentIdentity.keyId,
        };
        if (!isValidDeviceIdentityMaterial(identity)) {
            return {
                .error =
                    DeviceIdentityError::KeyExportFailure,
            };
        }
        return {
            .identity = std::move(identity),
            .error = DeviceIdentityError::None,
        };
    } catch (...) {
        return {
            .error = DeviceIdentityError::KeyExportFailure,
        };
    }
}

bool isValidDeviceIdentityMaterial(
    const DeviceIdentityMaterial& identity) noexcept
{
    try {
        if (!keyPairMatches(
                EVP_PKEY_ED25519,
                identity.signingPrivateKey,
                identity.signingPublicKey)) {
            return false;
        }
        if (identity.encryptionKeyOwner ==
            DeviceEncryptionKeyOwner::LocalAgent) {
            return identity.encryptionPrivateKey.size() == 0U &&
                agent::isValidAgentEncryptionIdentity({
                    .publicKey = identity.encryptionPublicKey,
                    .keyId = identity.encryptionKeyId,
                });
        }
        const auto expectedKeyId =
            deriveEncryptionKeyId(
                identity.encryptionPublicKey);
        return identity.encryptionPrivateKey.size() == 32U &&
            keyPairMatches(
                EVP_PKEY_X25519,
                identity.encryptionPrivateKey,
                identity.encryptionPublicKey) &&
            expectedKeyId.has_value() &&
            identity.encryptionKeyId == *expectedKeyId;
    } catch (...) {
        return false;
    }
}

std::string_view deviceIdentityErrorCode(
    const DeviceIdentityError error) noexcept
{
    switch (error) {
    case DeviceIdentityError::None:
        return "none";
    case DeviceIdentityError::KeyGenerationFailure:
        return "key_generation_failure";
    case DeviceIdentityError::KeyExportFailure:
        return "key_export_failure";
    case DeviceIdentityError::DigestFailure:
        return "digest_failure";
    }
    return "unknown";
}

} // namespace devour::client
