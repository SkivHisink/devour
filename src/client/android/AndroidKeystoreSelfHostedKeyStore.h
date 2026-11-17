#pragma once

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

#include "client/SelfHostedKeyCatalog.h"
#include "client/android/AndroidKeystoreRecordStore.h"

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>

namespace devour::client {

// The existing Android Keystore transport admits at most one MiB per opaque
// record. Keep the platform bound explicit instead of changing its envelope.
inline constexpr std::size_t MaximumAndroidSelfHostedCatalogBytes = 1024U * 1024U;

enum class AndroidSelfHostedKeyStoreError {
    None,
    NotFound,
    InvalidCatalog,
    UnprotectFailure,
    WriteFailure,
    MutationRejected,
    Conflict,
    LimitExceeded,
};

struct AndroidSelfHostedKeyStoreLoad {
    std::optional<SelfHostedKeyCatalog> catalog;
    AndroidSelfHostedKeyStoreError error{AndroidSelfHostedKeyStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    { return catalog.has_value() && error == AndroidSelfHostedKeyStoreError::None; }
};

// Opaque protected-record boundary; production uses Keystore AES-GCM and
// AtomicFile. The injectable boundary supports inert CAS/codec host tests.
class IAndroidSelfHostedCatalogRecordBackend {
public:
    virtual ~IAndroidSelfHostedCatalogRecordBackend() = default;
    [[nodiscard]] virtual android_secure::AndroidKeystoreRecordLoad load() = 0;
    [[nodiscard]] virtual android_secure::AndroidKeystoreRecordError addIfAbsent(
        std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding) = 0;
    [[nodiscard]] virtual android_secure::AndroidKeystoreRecordError replaceIfBindingMatches(
        std::span<const std::uint8_t> record, std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) = 0;
};

class AndroidKeystoreSelfHostedKeyStore final {
public:
    explicit AndroidKeystoreSelfHostedKeyStore(std::string service);
    explicit AndroidKeystoreSelfHostedKeyStore(
        std::unique_ptr<IAndroidSelfHostedCatalogRecordBackend> backend);
    [[nodiscard]] AndroidSelfHostedKeyStoreLoad load() noexcept;
    // A conflicting writer fails closed; the callback is never replayed, as it
    // may have consumed a move-only private configuration during the attempt.
    [[nodiscard]] AndroidSelfHostedKeyStoreLoad mutate(
        const std::function<bool(SelfHostedKeyCatalog&)>& operation) noexcept;

private:
    std::unique_ptr<IAndroidSelfHostedCatalogRecordBackend> backend_;
    std::mutex mutex_;
};

} // namespace devour::client

#endif
