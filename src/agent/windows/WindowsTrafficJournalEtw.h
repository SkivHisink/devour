#pragma once

#ifdef _WIN32

#include "agent/WireGuardConfiguration.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

struct _EVENT_RECORD;

namespace devour::agent {

struct WindowsTrafficJournalFlow {
    WireGuardIpAddress source;
    WireGuardIpAddress destination;
    std::uint16_t sourcePort{0U};
    std::uint16_t destinationPort{0U};
    std::uint32_t pid{0U};
    bool udp{false};
    std::int64_t unixMilliseconds{0};
};

struct WindowsTrafficJournalDns {
    std::string queryName;
    std::string results;
    std::uint32_t pid{0U};
    std::int64_t unixMilliseconds{0};
};

using WindowsTrafficJournalEvent = std::variant<WindowsTrafficJournalFlow, WindowsTrafficJournalDns>;

enum class WindowsTrafficJournalEtwKind : std::uint8_t { TcpV4, TcpV6, UdpV4, UdpV6, Dns };

struct WindowsTrafficJournalRawEvent {
    WindowsTrafficJournalEtwKind kind{WindowsTrafficJournalEtwKind::TcpV4};
    std::uint16_t size{0U};
    std::uint32_t pid{0U};
    std::int64_t unixMilliseconds{0};
    std::array<std::uint8_t, 4096U> payload;

    WindowsTrafficJournalRawEvent() noexcept = default;
    WindowsTrafficJournalRawEvent(const WindowsTrafficJournalRawEvent& other) noexcept { *this = other; }
    WindowsTrafficJournalRawEvent& operator=(const WindowsTrafficJournalRawEvent& other) noexcept
    {
        if (this == &other) return *this;
        kind = other.kind;
        size = other.size <= payload.size() ? other.size : 0U;
        pid = other.pid;
        unixMilliseconds = other.unixMilliseconds;
        std::memcpy(payload.data(), other.payload.data(), size);
        return *this;
    }
};

enum class WindowsTrafficJournalEtwCopy : std::uint8_t { Ignored, Dropped, Copied };

[[nodiscard]] WindowsTrafficJournalEtwCopy copyWindowsTrafficJournalEtwEvent(
    const _EVENT_RECORD& record, WindowsTrafficJournalRawEvent& raw) noexcept;
[[nodiscard]] std::optional<WindowsTrafficJournalEvent> decodeWindowsTrafficJournalEtw(
    const WindowsTrafficJournalRawEvent& raw);

using WindowsTrafficJournalEtwSink = void (*)(void*, const WindowsTrafficJournalRawEvent&) noexcept;

class IWindowsTrafficJournalEtw {
public:
    virtual ~IWindowsTrafficJournalEtw() = default;
    // The owner serializes lifecycle calls. The callback is finished when stop returns.
    [[nodiscard]] virtual std::uint32_t cleanupStale() noexcept = 0;
    [[nodiscard]] virtual std::uint32_t start(WindowsTrafficJournalEtwSink sink, void* context) noexcept = 0;
    virtual void stop() noexcept = 0;
    [[nodiscard]] virtual std::uint32_t failure() const noexcept = 0;
    // Includes local copy drops and ETW loss notices (one or more events per notice).
    [[nodiscard]] virtual std::uint64_t dropped() const noexcept = 0;
};

[[nodiscard]] std::unique_ptr<IWindowsTrafficJournalEtw> makeWindowsTrafficJournalEtw();

inline constexpr std::wstring_view WindowsTrafficJournalCrashGuardArgument = L"--traffic-journal-crash-guard";
[[nodiscard]] int runWindowsTrafficJournalCrashGuard(int argc, wchar_t* const* argv) noexcept;

} // namespace devour::agent

#endif
