#pragma once

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace devour::client::android_secure {

enum class AndroidKeystoreRecordError {
    None,
    NotFound,
    AccessDenied,
    DecodeFailure,
    InvalidRecord,
    Conflict,
    StorageFailure,
};

struct AndroidKeystoreRecordLoad {
    profile::SecretBytes record;
    AndroidKeystoreRecordError error{
        AndroidKeystoreRecordError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == AndroidKeystoreRecordError::None;
    }
};

// Stores one opaque application record in an app-private AtomicFile. The
// record and its CAS binding are encrypted together with a non-exportable
// Android Keystore AES-GCM key. Java owns the JVM/process locking boundary;
// C++ accepts only an exact, versioned JNI response envelope.
class AndroidKeystoreRecordStore final {
public:
    AndroidKeystoreRecordStore(
        std::string service,
        std::string account,
        std::size_t maximumRecordSize);
    ~AndroidKeystoreRecordStore();

    AndroidKeystoreRecordStore(
        const AndroidKeystoreRecordStore&) = delete;
    AndroidKeystoreRecordStore& operator=(
        const AndroidKeystoreRecordStore&) = delete;

    [[nodiscard]] AndroidKeystoreRecordError save(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) const;
    [[nodiscard]] AndroidKeystoreRecordError addIfAbsent(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) const;
    [[nodiscard]] AndroidKeystoreRecordError replaceIfBindingMatches(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) const;
    [[nodiscard]] AndroidKeystoreRecordLoad load() const;
    [[nodiscard]] AndroidKeystoreRecordError remove() const;
    [[nodiscard]] AndroidKeystoreRecordError removeIfBindingMatches(
        std::span<const std::uint8_t> binding) const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::client::android_secure

#endif
