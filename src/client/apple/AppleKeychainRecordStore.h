#pragma once

#if defined(__APPLE__)

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace devour::client::apple {

enum class AppleKeychainRecordError {
    None,
    NotFound,
    AccessDenied,
    DecodeFailure,
    InvalidRecord,
    Conflict,
    StorageFailure,
};

struct AppleKeychainRecordLoad {
    profile::SecretBytes record;
    AppleKeychainRecordError error{AppleKeychainRecordError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == AppleKeychainRecordError::None;
    }
};

// Stores one opaque record in the data-protection Keychain. The caller owns
// serialization and validation; kSecAttrGeneric is a compare-and-delete
// binding used to prevent a stale lifecycle operation deleting a replacement.
class AppleKeychainRecordStore final {
public:
    AppleKeychainRecordStore(
        std::string service,
        std::string account,
        std::string accessGroup,
        std::size_t maximumRecordSize);

    [[nodiscard]] AppleKeychainRecordError save(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) const;
    [[nodiscard]] AppleKeychainRecordError addIfAbsent(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) const;
    [[nodiscard]] AppleKeychainRecordError replaceIfBindingMatches(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) const;
    [[nodiscard]] AppleKeychainRecordLoad load() const;
    [[nodiscard]] AppleKeychainRecordError remove() const;
    [[nodiscard]] AppleKeychainRecordError removeIfBindingMatches(
        std::span<const std::uint8_t> binding) const;

private:
    std::string service_;
    std::string account_;
    std::string accessGroup_;
    std::size_t maximumRecordSize_;
};

} // namespace devour::client::apple

#endif
