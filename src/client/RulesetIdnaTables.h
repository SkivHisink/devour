#pragma once
#include <string_view>
namespace devour::client::ruleset_detail {
// ASCII wire only; Python reference uses IDNA2003 / Unicode 3.2 nameprep.
[[nodiscard]] bool validAlabel(std::string_view label);
} // namespace devour::client::ruleset_detail
