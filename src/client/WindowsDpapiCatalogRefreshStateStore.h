#pragma once

#ifdef _WIN32

#include "client/CatalogRefreshStateStore.h"

#include <filesystem>
#include <string>

namespace devour::client {

class WindowsDpapiCatalogRefreshStateStore final
    : public ICatalogRefreshStateStore {
public:
    WindowsDpapiCatalogRefreshStateStore(
        std::filesystem::path rootDirectory,
        std::string stateId);

    [[nodiscard]] CatalogRefreshStateLoad load() override;
    [[nodiscard]] CatalogRefreshStateStoreError save(
        const CatalogRefreshState& state) override;

private:
    [[nodiscard]] std::filesystem::path statePath() const;

    std::filesystem::path rootDirectory_;
    std::string stateId_;
};

} // namespace devour::client

#endif
