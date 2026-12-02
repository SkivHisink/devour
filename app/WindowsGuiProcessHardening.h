#pragma once

#include <cstdint>

namespace devour::app {

struct WindowsGuiProcessHardeningResult {
    std::uint32_t processAccessError;
    std::uint32_t imageLoadError;
    std::uint32_t extensionPointError;
};

[[nodiscard]] WindowsGuiProcessHardeningResult hardenWindowsGuiProcess() noexcept;

} // namespace devour::app
