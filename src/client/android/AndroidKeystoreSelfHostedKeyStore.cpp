#include "client/android/AndroidKeystoreSelfHostedKeyStore.h"

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

#include "client/SelfHostedKeyCatalogCodec.h"
#include "profile/OpenSslCrypto.h"

#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {

using RecordError = android_secure::AndroidKeystoreRecordError;
using StoreError = AndroidSelfHostedKeyStoreError;

class KeystoreCatalogRecordBackend final : public IAndroidSelfHostedCatalogRecordBackend {
public:
    explicit KeystoreCatalogRecordBackend(std::string service)
        : store_(std::move(service), "saved-key-catalog-v1", MaximumAndroidSelfHostedCatalogBytes) {}

    [[nodiscard]] android_secure::AndroidKeystoreRecordLoad load() override
    { return store_.load(); }
    [[nodiscard]] RecordError addIfAbsent(const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    { return store_.addIfAbsent(record, binding); }
    [[nodiscard]] RecordError replaceIfBindingMatches(const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    { return store_.replaceIfBindingMatches(record, expectedBinding, replacementBinding); }

private:
    android_secure::AndroidKeystoreRecordStore store_;
};

[[nodiscard]] StoreError loadError(const RecordError error) noexcept
{
    if (error == RecordError::NotFound) return StoreError::NotFound;
    if (error == RecordError::InvalidRecord) return StoreError::InvalidCatalog;
    return StoreError::UnprotectFailure;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 32U>> bindingFor(
    const profile::SecretBytes& record) noexcept
{
    return profile::sha256({reinterpret_cast<const char*>(record.bytes().data()), record.size()});
}

} // namespace

AndroidKeystoreSelfHostedKeyStore::AndroidKeystoreSelfHostedKeyStore(std::string service)
    : AndroidKeystoreSelfHostedKeyStore(std::make_unique<KeystoreCatalogRecordBackend>(std::move(service))) {}

AndroidKeystoreSelfHostedKeyStore::AndroidKeystoreSelfHostedKeyStore(
    std::unique_ptr<IAndroidSelfHostedCatalogRecordBackend> backend)
    : backend_(std::move(backend))
{
    if (!backend_) throw std::invalid_argument("Android saved-key store requires a protected backend");
}

AndroidSelfHostedKeyStoreLoad AndroidKeystoreSelfHostedKeyStore::load() noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        auto loaded = backend_->load();
        if (!loaded.loaded()) return {.error = loadError(loaded.error)};
        if (loaded.record.size() > MaximumAndroidSelfHostedCatalogBytes) return {.error = StoreError::LimitExceeded};
        auto decoded = SelfHostedKeyCatalogCodec::decode(loaded.record);
        if (!decoded.decoded()) return {.error = StoreError::InvalidCatalog};
        return {.catalog = std::move(decoded.catalog)};
    } catch (...) { return {.error = StoreError::UnprotectFailure}; }
}

AndroidSelfHostedKeyStoreLoad AndroidKeystoreSelfHostedKeyStore::mutate(
    const std::function<bool(SelfHostedKeyCatalog&)>& operation) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        auto loaded = backend_->load();
        const bool missing = loaded.error == RecordError::NotFound;
        if (!missing && !loaded.loaded()) return {.error = loadError(loaded.error)};
        SelfHostedKeyCatalog catalog;
        std::optional<std::array<std::uint8_t, 32U>> previousBinding;
        if (!missing) {
            if (loaded.record.size() > MaximumAndroidSelfHostedCatalogBytes) return {.error = StoreError::LimitExceeded};
            auto decoded = SelfHostedKeyCatalogCodec::decode(loaded.record);
            if (!decoded.decoded()) return {.error = StoreError::InvalidCatalog};
            previousBinding = bindingFor(loaded.record);
            if (!previousBinding) return {.error = StoreError::UnprotectFailure};
            catalog = std::move(*decoded.catalog);
        }
        const auto previousRevision = catalog.revision();
        if (!operation || !operation(catalog) || catalog.revision() < previousRevision)
            return {.error = StoreError::MutationRejected};
        auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
        if (!encoded.encoded()) return {.error = StoreError::InvalidCatalog};
        if (encoded.bytes.size() > MaximumAndroidSelfHostedCatalogBytes) return {.error = StoreError::LimitExceeded};
        const auto replacementBinding = bindingFor(encoded.bytes);
        if (!replacementBinding) return {.error = StoreError::WriteFailure};
        const auto written = missing
            ? backend_->addIfAbsent(encoded.bytes.bytes(), *replacementBinding)
            : backend_->replaceIfBindingMatches(encoded.bytes.bytes(), *previousBinding, *replacementBinding);
        if (written == RecordError::Conflict) return {.error = StoreError::Conflict};
        if (written != RecordError::None) return {.error = StoreError::WriteFailure};
        return {.catalog = std::move(catalog)};
    } catch (...) { return {.error = StoreError::WriteFailure}; }
}

} // namespace devour::client

#endif
