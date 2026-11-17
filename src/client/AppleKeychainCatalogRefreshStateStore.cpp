#include "client/AppleKeychainCatalogRefreshStateStore.h"

#if defined(__APPLE__)

#include "client/CatalogRefreshStateRecordCodec.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {

constexpr std::string_view AccountPrefix = "catalog-refresh-v1:";
constexpr std::size_t MaximumSerializedRecordSize = 1024U;

[[nodiscard]] std::string accountFor(const std::string_view stateId)
{
    return std::string(AccountPrefix) + std::string(stateId);
}

[[nodiscard]] CatalogRefreshStateStoreError mapSaveError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::None:
        return CatalogRefreshStateStoreError::None;
    case apple::AppleKeychainRecordError::AccessDenied:
        return CatalogRefreshStateStoreError::ProtectFailure;
    case apple::AppleKeychainRecordError::InvalidRecord:
        return CatalogRefreshStateStoreError::InvalidState;
    case apple::AppleKeychainRecordError::NotFound:
    case apple::AppleKeychainRecordError::DecodeFailure:
    case apple::AppleKeychainRecordError::Conflict:
    case apple::AppleKeychainRecordError::StorageFailure:
        return CatalogRefreshStateStoreError::WriteFailure;
    }
    return CatalogRefreshStateStoreError::WriteFailure;
}

[[nodiscard]] CatalogRefreshStateLoad mapLoadError(
    const apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case apple::AppleKeychainRecordError::NotFound:
        return {.error = CatalogRefreshStateStoreError::NotFound};
    case apple::AppleKeychainRecordError::AccessDenied:
    case apple::AppleKeychainRecordError::DecodeFailure:
    case apple::AppleKeychainRecordError::InvalidRecord:
        return {.error = CatalogRefreshStateStoreError::UnprotectFailure};
    case apple::AppleKeychainRecordError::None:
    case apple::AppleKeychainRecordError::Conflict:
    case apple::AppleKeychainRecordError::StorageFailure:
        return {.error = CatalogRefreshStateStoreError::ReadFailure};
    }
    return {.error = CatalogRefreshStateStoreError::ReadFailure};
}

} // namespace

AppleKeychainCatalogRefreshStateStore::
    AppleKeychainCatalogRefreshStateStore(
        std::string service,
        std::string stateId,
        std::string accessGroup)
    : recordStore_(
          std::move(service),
          accountFor(stateId),
          std::move(accessGroup),
          MaximumSerializedRecordSize),
      stateId_(std::move(stateId))
{
    if (!catalog_refresh_record::isValidStateId(stateId_)) {
        throw std::invalid_argument(
            "invalid Apple catalog-refresh state identity");
    }
}

CatalogRefreshStateLoad AppleKeychainCatalogRefreshStateStore::load()
{
    try {
        auto loaded = recordStore_.load();
        if (!loaded.loaded()) {
            return mapLoadError(loaded.error);
        }
        const auto state = catalog_refresh_record::parse(
            stateId_, loaded.record.bytes());
        if (!state) {
            return {
                .error =
                    CatalogRefreshStateStoreError::UnprotectFailure,
            };
        }
        return {
            .state = *state,
            .error = CatalogRefreshStateStoreError::None,
        };
    } catch (...) {
        return {.error = CatalogRefreshStateStoreError::ReadFailure};
    }
}

CatalogRefreshStateStoreError
AppleKeychainCatalogRefreshStateStore::save(
    const CatalogRefreshState& state)
{
    try {
        if (!isValidCatalogRefreshState(state)) {
            return CatalogRefreshStateStoreError::InvalidState;
        }
        auto serialized =
            catalog_refresh_record::serialize(stateId_, state);
        profile::SecretBytes record(std::move(serialized));
        return mapSaveError(recordStore_.save(
            record.bytes(),
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(stateId_.data()),
                stateId_.size())));
    } catch (...) {
        return CatalogRefreshStateStoreError::WriteFailure;
    }
}

} // namespace devour::client

#endif
