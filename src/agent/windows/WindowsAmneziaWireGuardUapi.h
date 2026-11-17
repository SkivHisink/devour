#pragma once

#ifdef _WIN32

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent::detail {

// One deadline covers pipe availability, the complete request and every reply
// fragment. Exposed separately so a stalled local pipe can exercise the actual
// native exchange without starting a helper service or changing networking.
[[nodiscard]] std::optional<std::string> exchangeWindowsAmneziaWireGuardUapi(
    std::wstring_view pipeName,
    std::chrono::milliseconds timeout) noexcept;

} // namespace devour::agent::detail

#endif
