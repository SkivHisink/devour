#pragma once

#include "client/CatalogRefreshStateStore.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::client::catalog_refresh_record {

[[nodiscard]] bool isValidStateId(std::string_view stateId) noexcept;

// Preserves the existing RBCR0001 fixed-width persisted schema.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    std::string_view stateId,
    const CatalogRefreshState& state);

[[nodiscard]] std::optional<CatalogRefreshState> parse(
    std::string_view expectedStateId,
    std::span<const std::uint8_t> plaintext);

} // namespace devour::client::catalog_refresh_record
