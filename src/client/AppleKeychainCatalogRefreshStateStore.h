#pragma once

#if defined(__APPLE__)

#include "client/CatalogRefreshStateStore.h"
#include "client/apple/AppleKeychainRecordStore.h"

#include <string>

namespace devour::client {

class AppleKeychainCatalogRefreshStateStore final
    : public ICatalogRefreshStateStore {
public:
    AppleKeychainCatalogRefreshStateStore(
        std::string service,
        std::string stateId,
        std::string accessGroup = {});

    [[nodiscard]] CatalogRefreshStateLoad load() override;
    [[nodiscard]] CatalogRefreshStateStoreError save(
        const CatalogRefreshState& state) override;

private:
    apple::AppleKeychainRecordStore recordStore_;
    std::string stateId_;
};

} // namespace devour::client

#endif
