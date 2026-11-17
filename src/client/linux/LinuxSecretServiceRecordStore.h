#pragma once

#if defined(__linux__) || \
    defined(DEVOUR_LINUX_STORAGE_HOST_CONTRACT)

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace devour::client::linux_secure {

enum class LinuxSecretServiceRecordError {
    None,
    NotFound,
    AccessDenied,
    DecodeFailure,
    InvalidRecord,
    Conflict,
    StorageFailure,
};

struct LinuxSecretServiceRecordLoad {
    profile::SecretBytes record;
    LinuxSecretServiceRecordError error{
        LinuxSecretServiceRecordError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == LinuxSecretServiceRecordError::None;
    }
};

// Stores one opaque application record in Secret Service. Every operation is
// serialized through a verified per-user XDG_RUNTIME_DIR lock. CAS bindings
// remain inside the encrypted value; D-Bus attributes contain identifiers
// only and are not treated as confidential or authoritative.
class LinuxSecretServiceRecordStore final {
public:
    LinuxSecretServiceRecordStore(
        std::string service,
        std::string account,
        std::size_t maximumRecordSize);
    ~LinuxSecretServiceRecordStore();

    LinuxSecretServiceRecordStore(
        const LinuxSecretServiceRecordStore&) = delete;
    LinuxSecretServiceRecordStore& operator=(
        const LinuxSecretServiceRecordStore&) = delete;

    [[nodiscard]] LinuxSecretServiceRecordError save(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) const;
    [[nodiscard]] LinuxSecretServiceRecordError addIfAbsent(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) const;
    [[nodiscard]] LinuxSecretServiceRecordError replaceIfBindingMatches(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) const;
    [[nodiscard]] LinuxSecretServiceRecordLoad load() const;
    [[nodiscard]] LinuxSecretServiceRecordError remove() const;
    [[nodiscard]] LinuxSecretServiceRecordError removeIfBindingMatches(
        std::span<const std::uint8_t> binding) const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::client::linux_secure

#endif
