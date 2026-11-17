#pragma once

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t LinuxJournalKeyBytes = 32U;
inline constexpr std::size_t LinuxJournalNonceBytes = 12U;
inline constexpr std::size_t LinuxJournalTagBytes = 16U;
inline constexpr std::size_t MaximumLinuxJournalBindingBytes = 128U;
inline constexpr std::size_t MaximumLinuxJournalPlaintextBytes = 65536U;

enum class LinuxEncryptedJournalError {
    None,
    InvalidInput,
    RandomFailure,
    CryptoFailure,
    InvalidRecord,
    AuthenticationFailure,
};

struct LinuxEncryptedJournalSealResult {
    std::vector<std::uint8_t> record;
    LinuxEncryptedJournalError error{
        LinuxEncryptedJournalError::None};

    [[nodiscard]] bool sealed() const noexcept
    {
        return !record.empty() &&
            error == LinuxEncryptedJournalError::None;
    }
};

struct LinuxEncryptedJournalOpenResult {
    std::optional<profile::SecretBytes> plaintext;
    LinuxEncryptedJournalError error{
        LinuxEncryptedJournalError::None};

    [[nodiscard]] bool opened() const noexcept
    {
        return plaintext.has_value() &&
            error == LinuxEncryptedJournalError::None;
    }
};

// RBLJ0001 is a bounded AES-256-GCM envelope. The caller-supplied binding is
// authenticated as AAD but is never stored in the record, so one journal type,
// installation, or slot cannot replay another one's ciphertext. Key ownership
// and durable root-only storage remain responsibilities of the Linux daemon.
[[nodiscard]] LinuxEncryptedJournalSealResult sealLinuxJournalRecord(
    const profile::SecretBytes& key,
    std::string_view binding,
    const profile::SecretBytes& plaintext) noexcept;

[[nodiscard]] LinuxEncryptedJournalOpenResult openLinuxJournalRecord(
    const profile::SecretBytes& key,
    std::string_view binding,
    std::span<const std::uint8_t> record) noexcept;

[[nodiscard]] std::string_view linuxEncryptedJournalErrorCode(
    LinuxEncryptedJournalError error) noexcept;

} // namespace devour::agent
