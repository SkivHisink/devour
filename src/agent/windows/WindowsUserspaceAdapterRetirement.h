#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsInterfaceLookup.h"

#include <algorithm>
#include <chrono>
#include <optional>
#include <thread>

namespace devour::agent::detail {

// Wintun's PnP removal may finish after the child handle signals. Never turn a
// single early observation into permanent cleanup failure. The callbacks keep
// the same production deadline path testable without touching a real adapter.
template<class Observe, class Now, class Pause>
[[nodiscard]] bool waitForWindowsUserspaceAdapterRetirement(
    Observe&& exists, Now&& now, Pause&& pause,
    const std::chrono::milliseconds timeout)
{
    const auto deadline = now() + timeout;
    for (;;) {
        const std::optional<bool> observed = exists();
        if (observed && !*observed) return true;
        const auto current = now();
        if (current >= deadline) return false;
        pause((std::min)(std::chrono::milliseconds(50),
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - current)));
    }
}

[[nodiscard]] inline bool waitForWindowsUserspaceAdapterRetirement(
    const std::array<std::uint8_t, 16U>& guid,
    const std::chrono::milliseconds timeout = std::chrono::seconds(10))
{
    return waitForWindowsUserspaceAdapterRetirement([&]() -> std::optional<bool> {
        const auto found = windowsLookupInterfaceGuid(guid);
        return found.reliable ? std::optional<bool>{found.interfaceLuid.has_value()}
            : std::nullopt;
    }, [] { return std::chrono::steady_clock::now(); },
    [](const auto delay) { std::this_thread::sleep_for(delay); }, timeout);
}

} // namespace devour::agent::detail

#endif
