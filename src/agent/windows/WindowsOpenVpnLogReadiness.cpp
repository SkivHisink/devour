#include "agent/windows/WindowsOpenVpnLogReadiness.h"

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardNetworkPolicy.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <span>
#include <system_error>

namespace devour::agent {
namespace {

constexpr std::string_view DcoOpenedPrefix = "ovpn-dco device [";
constexpr std::string_view TapConfiguredPrefix =
    "Notified TAP-Windows driver to set a DHCP IP/netmask of ";
constexpr std::string_view InitializationComplete = "Initialization Sequence Completed";

[[nodiscard]] bool decimal(const std::string_view text) noexcept
{
    return !text.empty() && std::ranges::all_of(text, [](const char value) {
        return value >= '0' && value <= '9';
    });
}

template <typename T>
[[nodiscard]] bool unsignedDecimal(const std::string_view text, T& value) noexcept
{
    if (!decimal(text) || (text.size() > 1U && text.front() == '0')) return false;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, 10);
    return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}

[[nodiscard]] int hexDigit(const char value) noexcept
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

struct Frame {
    std::uint32_t flags{0U};
    std::string_view body;
};

[[nodiscard]] std::optional<Frame> parseFrame(const std::string_view line) noexcept
{
    if (line.empty() || line.size() > 1024U ||
        !std::ranges::all_of(line, [](const char value) { return value >= ' ' && value <= '~'; })) {
        return std::nullopt;
    }
    const auto dot = line.find('.');
    if (dot == std::string_view::npos || dot > 19U || line.size() <= dot + 8U ||
        line[dot + 7U] != ' ' || !decimal(line.substr(dot + 1U, 6U))) return std::nullopt;
    std::uint64_t seconds = 0U;
    if (!unsignedDecimal(line.substr(0U, dot), seconds) ||
        seconds > static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)())) {
        return std::nullopt;
    }
    const auto flagsStart = dot + 8U;
    const auto flagsEnd = line.find(' ', flagsStart);
    if (flagsEnd == std::string_view::npos || flagsEnd == flagsStart ||
        flagsEnd - flagsStart > 8U || flagsEnd + 1U == line.size()) return std::nullopt;
    const auto flagsText = line.substr(flagsStart, flagsEnd - flagsStart);
    if ((flagsText.size() > 1U && flagsText.front() == '0') ||
        !std::ranges::all_of(flagsText, [](const char value) { return hexDigit(value) >= 0; })) {
        return std::nullopt;
    }
    Frame result;
    const auto parsed = std::from_chars(flagsText.data(), flagsText.data() + flagsText.size(), result.flags, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != flagsText.data() + flagsText.size()) return std::nullopt;
    result.body = line.substr(flagsEnd + 1U);
    return result;
}

[[nodiscard]] bool consumePrefix(std::string_view& value, const std::string_view prefix) noexcept
{
    if (!value.starts_with(prefix)) return false;
    value.remove_prefix(prefix.size());
    return true;
}

[[nodiscard]] bool parseIpv4(std::string_view text, WireGuardIpAddress& address) noexcept
{
    address = {};
    for (std::size_t index = 0U; index < 4U; ++index) {
        const auto dot = text.find('.');
        if ((index < 3U) != (dot != std::string_view::npos)) return false;
        const auto part = index < 3U ? text.substr(0U, dot) : text;
        std::uint32_t octet = 0U;
        if (part.size() > 3U || !unsignedDecimal(part, octet) || octet > 255U) return false;
        address.bytes[index] = static_cast<std::uint8_t>(octet);
        if (index < 3U) text.remove_prefix(dot + 1U);
    }
    return true;
}

[[nodiscard]] bool matchesGuid(const std::string_view text,
    const std::array<std::uint8_t, 16U>& expected) noexcept
{
    if (text.size() != 38U || text.front() != '{' || text.back() != '}') return false;
    // GUID Data1/Data2/Data3 are little-endian in native Windows memory.
    constexpr std::array<std::size_t, 16U> NativeByteOrder{
        3U, 2U, 1U, 0U, 5U, 4U, 7U, 6U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U};
    std::size_t offset = 1U;
    for (std::size_t index = 0U; index < NativeByteOrder.size(); ++index) {
        if (index == 4U || index == 6U || index == 8U || index == 10U) {
            if (text[offset++] != '-') return false;
        }
        const int high = hexDigit(text[offset++]);
        const int low = hexDigit(text[offset++]);
        if (high < 0 || low < 0 ||
            static_cast<std::uint8_t>((high << 4) | low) != expected[NativeByteOrder[index]]) return false;
    }
    return offset == 37U;
}

[[nodiscard]] std::optional<WindowsOpenVpnTapNegotiation> parseTapNegotiation(
    std::string_view body, const std::array<std::uint8_t, 16U>& guid) noexcept
{
    if (!consumePrefix(body, TapConfiguredPrefix)) return std::nullopt;
    const auto slash = body.find('/');
    WindowsOpenVpnTapNegotiation result;
    result.address.prefixLength = 30U;
    if (slash == std::string_view::npos || !parseIpv4(body.substr(0U, slash), result.address.address)) {
        return std::nullopt;
    }
    body.remove_prefix(slash);
    if (!consumePrefix(body, "/255.255.255.252 on interface ") || body.size() < 38U ||
        !matchesGuid(body.substr(0U, 38U), guid)) return std::nullopt;
    body.remove_prefix(38U);
    if (!consumePrefix(body, " [DHCP-serv: ")) return std::nullopt;
    constexpr std::string_view LeaseMarker = ", lease-time: ";
    const auto lease = body.find(LeaseMarker);
    if (lease == std::string_view::npos || !parseIpv4(body.substr(0U, lease), result.gateway)) return std::nullopt;
    body.remove_prefix(lease + LeaseMarker.size());
    if (!body.ends_with(']')) return std::nullopt;
    body.remove_suffix(1U);
    std::uint32_t seconds = 0U;
    if (!unsignedDecimal(body, seconds) || seconds == 0U) return std::nullopt;
    const std::array<WireGuardIpPrefix, 1U> addresses{result.address};
    if (!isValidWindowsLanGateway(addresses, result.gateway)) return std::nullopt;
    return result;
}

[[nodiscard]] bool revokesReadiness(const Frame& frame) noexcept
{
    // Pinned OpenVPN 2.7.5 error.h: fatal=1<<4, nonfatal=1<<5,
    // usage-small=1<<13. Warnings alone are not a restart signal.
    if ((frame.flags & (0x10U | 0x20U | 0x2000U)) != 0U) return true;
    constexpr std::array<std::string_view, 13U> Markers{
        "SIGUSR1", "SIGTERM", "SIGINT", "SIGHUP", "TLS Error", "TLS ERROR:", "AUTH_FAILED",
        "Connection reset", "RECONNECTING", "Exiting", "Restart pause",
        "Closing TUN/TAP interface", "Closing DCO interface"};
    return std::ranges::any_of(Markers, [&](const std::string_view marker) {
        return frame.body.find(marker) != std::string_view::npos;
    });
}

} // namespace

WindowsOpenVpnLogReadiness::WindowsOpenVpnLogReadiness(const WindowsOpenVpnDriver driver,
    const std::string_view alias, const std::array<std::uint8_t, 16U>& guid)
    : driver_(driver), guid_(guid)
{
    configured_ = (driver == WindowsOpenVpnDriver::Dco || driver == WindowsOpenVpnDriver::TapWindows6) &&
        !alias.empty() && alias.size() <= alias_.size() &&
        std::ranges::all_of(alias, [](const char value) {
            return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                (value >= '0' && value <= '9') || value == '_' || value == '-';
        });
    if (configured_) {
        std::copy(alias.begin(), alias.end(), alias_.begin());
        aliasSize_ = alias.size();
    }
}

void WindowsOpenVpnLogReadiness::consumeLine(const std::string_view line) noexcept
{
    const auto frame = parseFrame(line);
    if (!configured_ || !frame || revokesReadiness(*frame)) {
        reset();
        return;
    }
    auto body = frame->body;
    if (body.starts_with(DcoOpenedPrefix)) {
        reset();
        body.remove_prefix(DcoOpenedPrefix.size());
        const std::string_view alias(alias_.data(), aliasSize_);
        if (frame->flags == 1U && driver_ == WindowsOpenVpnDriver::Dco &&
            consumePrefix(body, alias) && body == "] opened") opened_ = true;
        return;
    }
    if (body.starts_with(TapConfiguredPrefix)) {
        reset();
        if (frame->flags == 1U && driver_ == WindowsOpenVpnDriver::TapWindows6) {
            tapNegotiation_ = parseTapNegotiation(body, guid_);
            opened_ = tapNegotiation_.has_value();
        }
        return;
    }
    if (body.starts_with(InitializationComplete)) {
        if (frame->flags != 1U || body != InitializationComplete) {
            reset();
            return;
        }
        ready_ = opened_ && (driver_ == WindowsOpenVpnDriver::Dco || tapNegotiation_.has_value());
    }
}

void WindowsOpenVpnLogReadiness::consumeChunk(const std::string_view chunk) noexcept
{
    for (const char value : chunk) {
        if (dropOverflow_) {
            if (value == '\n') dropOverflow_ = false;
            continue;
        }
        if (value == '\n') {
            std::size_t length = lineSize_;
            if (length != 0U && lineBuffer_[length - 1U] == '\r') --length;
            // consumeLine may reset semantic readiness. Framing belongs to
            // this stream and must be advanced before dispatching the line.
            lineSize_ = 0U;
            consumeLine(std::string_view(lineBuffer_.data(), length));
            lineBuffer_.fill('\0');
            continue;
        }
        // Permit 1024 content bytes plus one possible terminal CR. Anything
        // larger is discarded through its LF, never reparsed from a suffix.
        if (lineSize_ >= 1025U || (lineSize_ == 1024U && value != '\r')) {
            reset();
            lineSize_ = 0U;
            lineBuffer_.fill('\0');
            dropOverflow_ = true;
            continue;
        }
        lineBuffer_[lineSize_++] = value;
    }
}

void WindowsOpenVpnLogReadiness::reset() noexcept
{
    opened_ = false;
    ready_ = false;
    tapNegotiation_.reset();
}

bool WindowsOpenVpnLogReadiness::opened() const noexcept { return opened_; }
bool WindowsOpenVpnLogReadiness::ready() const noexcept { return ready_; }
std::optional<WindowsOpenVpnTapNegotiation> WindowsOpenVpnLogReadiness::tapNegotiation() const noexcept
{
    return tapNegotiation_;
}

} // namespace devour::agent

#endif
