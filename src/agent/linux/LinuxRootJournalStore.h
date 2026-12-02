#pragma once

#if defined(__linux__)

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumLinuxRootJournalRecordBytes = 66000U;
inline constexpr std::size_t MaximumLinuxRootJournalNameBytes = 48U;

enum class LinuxRootJournalStoreError {
    None,
    NotFound,
    AccessDenied,
    InvalidName,
    InvalidRecord,
    RandomFailure,
    StorageFailure,
};

struct LinuxRootJournalRecordLoad {
    std::vector<std::uint8_t> record;
    LinuxRootJournalStoreError error{
        LinuxRootJournalStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return !record.empty() &&
            error == LinuxRootJournalStoreError::None;
    }
};

struct LinuxRootJournalKeyLoad {
    profile::SecretBytes key;
    LinuxRootJournalStoreError error{
        LinuxRootJournalStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return key.size() == 32U &&
            error == LinuxRootJournalStoreError::None;
    }
};

[[nodiscard]] bool isCanonicalLinuxRootJournalName(
    std::string_view value) noexcept;

// Linux-only durable storage for the privileged mechanism. The directory is a
// packaging contract, not user configuration: /var/lib/devour-vpn must already
// exist as a local root-owned 0700 directory. Generic records must already be
// authenticated RBLJ0001 ciphertext; the raw root-only key has a separate API.
class LinuxRootJournalStore final {
public:
    [[nodiscard]] LinuxRootJournalRecordLoad load(
        const std::string& name, bool waitForLock = true) const;
    [[nodiscard]] LinuxRootJournalStoreError save(
        const std::string& name,
        std::span<const std::uint8_t> sealedRecord, bool waitForLock = true) const;
    [[nodiscard]] LinuxRootJournalStoreError remove(
        const std::string& name, bool waitForLock = true) const;
    [[nodiscard]] LinuxRootJournalKeyLoad loadOrCreateKey(bool waitForLock = true) const;
};

[[nodiscard]] std::string_view linuxRootJournalStoreErrorCode(
    LinuxRootJournalStoreError error) noexcept;

} // namespace devour::agent

#endif
