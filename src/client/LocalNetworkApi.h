#pragma once
#include "client/ClientApi.h"
namespace devour::client {
[[nodiscard]] std::optional<std::string> localNetworkRequestBody(const LocalNetworkCommand& command) noexcept;
// Schema 1 remains compatible with legacy one-room documents. Additive
// activation/limits metadata is bounded and strictly typed when present.
[[nodiscard]] std::optional<LocalNetworks> parseLocalNetworksDocument(std::string_view document) noexcept;
}
