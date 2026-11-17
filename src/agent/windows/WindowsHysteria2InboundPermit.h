#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsUserspaceRuntimeSupport.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace devour::agent {

enum class WindowsHysteria2InboundFamily : std::uint8_t { Ipv4 = 4U, Ipv6 = 6U };

// Pure owned native shape. It accepts no path and installs no WFP objects.
// Copy/move are disabled because the native structure points into this owner.
class WindowsHysteria2InboundFilter final {
public:
    [[nodiscard]] static std::unique_ptr<WindowsHysteria2InboundFilter> create(
        WindowsUserspaceSlot slot, WindowsHysteria2InboundFamily family,
        std::uint64_t interfaceLuid, std::span<const std::uint8_t> applicationId) noexcept;
    [[nodiscard]] const FWPM_FILTER0& get() const noexcept { return filter_; }
    WindowsHysteria2InboundFilter(const WindowsHysteria2InboundFilter&) = delete;
    WindowsHysteria2InboundFilter& operator=(const WindowsHysteria2InboundFilter&) = delete;

private:
    WindowsHysteria2InboundFilter() = default;
    FWPM_FILTER0 filter_{};
    std::array<FWPM_FILTER_CONDITION0, 3U> conditions_{};
    std::vector<std::uint8_t> applicationBytes_;
    FWP_BYTE_BLOB applicationId_{};
    UINT64 interfaceLuid_{0U};
};

struct WindowsHysteria2InboundPermitFailure {
    std::uint32_t stage{0U};
    std::uint32_t nativeError{0U};
};

// One child's dynamic inbound TCP exception, restricted to its pinned installed
// executable and positively observed fixed TUN LUID. Closing this owner removes
// its complete dynamic session; it never adds persistent/UI firewall rules.
class WindowsHysteria2InboundPermit final {
public:
    [[nodiscard]] static std::unique_ptr<WindowsHysteria2InboundPermit> create(
        const std::filesystem::path& executable, std::string_view expectedSha256,
        WindowsUserspaceSlot slot, std::uint64_t interfaceLuid,
        WindowsHysteria2InboundPermitFailure& failure) noexcept;
    ~WindowsHysteria2InboundPermit();
    WindowsHysteria2InboundPermit(const WindowsHysteria2InboundPermit&) = delete;
    WindowsHysteria2InboundPermit& operator=(const WindowsHysteria2InboundPermit&) = delete;

private:
    struct State;
    explicit WindowsHysteria2InboundPermit(std::unique_ptr<State> state) noexcept;
    std::unique_ptr<State> state_;
};

} // namespace devour::agent

#endif
