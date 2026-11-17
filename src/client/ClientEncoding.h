#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace devour::client {

[[nodiscard]] std::string base64UrlEncode(
    std::span<const std::uint8_t> bytes);

} // namespace devour::client
