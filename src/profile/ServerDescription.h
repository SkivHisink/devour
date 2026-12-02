#pragma once

#include <map>
#include <string>
#include <string_view>

namespace devour::profile {

using ServerDescription = std::map<std::string, std::string, std::less<>>;

[[nodiscard]] std::string_view localizedServerDescription(
    const ServerDescription& description, std::string_view language);

} // namespace devour::profile
