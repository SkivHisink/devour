#pragma once

#include "profile/ServerDescription.h"

#include <nlohmann/json_fwd.hpp>

namespace devour::profile {

// The object comes from a strict UTF-8 JSON parser.
[[nodiscard]] bool readServerDescription(const nlohmann::json& object, ServerDescription& description);
[[nodiscard]] bool hasAsciiOutsideServerDescriptions(
    const nlohmann::json& document, std::string_view rowsKey);

} // namespace devour::profile
