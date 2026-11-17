#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace devour::profile {

[[nodiscard]] std::optional<std::vector<std::uint8_t>> decodeBase64Strict(
    std::string_view encoded);

} // namespace devour::profile

