#pragma once

#include <nlohmann/json_fwd.hpp>

#include <string>
#include <string_view>

namespace devour::profile {

[[nodiscard]] bool isServerCountryCode(std::string_view value);
[[nodiscard]] bool isServerPingHost(std::string_view value);
[[nodiscard]] bool readOptionalServerCountry(const nlohmann::json& object, std::string& value);
[[nodiscard]] bool readOptionalServerPingHost(const nlohmann::json& object, std::string& value);

} // namespace devour::profile
