#pragma once

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::client::secret_service {

inline constexpr std::size_t SessionAesKeySize = 16U;
inline constexpr std::size_t SessionAesIvSize = 16U;

struct DhKeyPair {
    profile::SecretBytes privateKey;
    std::vector<std::uint8_t> publicKey;
};

struct EncryptedSecret {
    std::vector<std::uint8_t> initializationVector;
    profile::SecretBytes ciphertext;
};

[[nodiscard]] std::optional<DhKeyPair> generateDhKeyPair();

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
dhPublicKeyForPrivate(std::span<const std::uint8_t> privateKey);

[[nodiscard]] std::optional<profile::SecretBytes> deriveSessionAesKey(
    std::span<const std::uint8_t> privateKey,
    std::span<const std::uint8_t> peerPublicKey);

[[nodiscard]] std::optional<EncryptedSecret> encryptSessionSecret(
    std::span<const std::uint8_t> aesKey,
    std::span<const std::uint8_t> plaintext,
    std::size_t maximumPlaintextSize);

[[nodiscard]] std::optional<profile::SecretBytes> decryptSessionSecret(
    std::span<const std::uint8_t> aesKey,
    std::span<const std::uint8_t> initializationVector,
    std::span<const std::uint8_t> ciphertext,
    std::size_t maximumPlaintextSize);

} // namespace devour::client::secret_service
