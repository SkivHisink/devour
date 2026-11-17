#pragma once

#ifdef _WIN32

#include "agent/OpenVpnClientConfig.h"
#include "agent/WireGuardConfiguration.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace devour::agent {

struct WindowsOpenVpnTapNegotiation {
    WireGuardIpPrefix address;
    WireGuardIpAddress gateway;

    [[nodiscard]] bool operator==(
        const WindowsOpenVpnTapNegotiation&) const noexcept = default;
};

// Feed owned process output through consumeChunk, or complete unterminated
// lines through consumeLine. The caller serializes access. reset revokes only
// semantic readiness; discard the parser at pipe/process boundaries so an
// unfinished frame cannot cross streams. No log history is retained/emitted.
class WindowsOpenVpnLogReadiness final {
public:
    WindowsOpenVpnLogReadiness(WindowsOpenVpnDriver driver,
        std::string_view alias, const std::array<std::uint8_t, 16U>& guid);

    void consumeLine(std::string_view line) noexcept;
    void consumeChunk(std::string_view chunk) noexcept;
    void reset() noexcept;
    [[nodiscard]] bool opened() const noexcept;
    [[nodiscard]] bool ready() const noexcept;
    [[nodiscard]] std::optional<WindowsOpenVpnTapNegotiation> tapNegotiation() const noexcept;

private:
    WindowsOpenVpnDriver driver_;
    std::array<char, 63U> alias_{};
    std::size_t aliasSize_{0U};
    std::array<std::uint8_t, 16U> guid_{};
    bool configured_{false};
    bool opened_{false};
    bool ready_{false};
    std::optional<WindowsOpenVpnTapNegotiation> tapNegotiation_;
    std::array<char, 1026U> lineBuffer_{};
    std::size_t lineSize_{0U};
    bool dropOverflow_{false};
};

} // namespace devour::agent

#endif
