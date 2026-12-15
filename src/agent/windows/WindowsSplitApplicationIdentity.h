#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace devour::agent {

// Resolves the selected executable to its exact ALE app ID. No WFP engine
// session is opened. Both the service and the editor use the same path rules.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> windowsSplitApplicationId(
    std::string_view executable, bool requireLiteralImage = false) noexcept;

} // namespace devour::agent
