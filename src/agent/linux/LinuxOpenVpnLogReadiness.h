#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace devour::agent {

class LinuxOpenVpnLogReadiness final {
public:
    void consumeChunk(std::string_view chunk) noexcept
    {
        while (!ready_ && !chunk.empty()) {
            const auto newline = chunk.find('\n');
            const auto part = chunk.substr(0U, newline);
            if (!overflow_ && part.size() <= line_.size() - size_) {
                std::ranges::copy(part, line_.data() + size_);
                size_ += part.size();
            } else {
                overflow_ = true;
            }
            if (newline == std::string_view::npos) return;
            ready_ = !overflow_ && matches(std::string_view(line_.data(), size_));
            size_ = 0U;
            overflow_ = false;
            chunk.remove_prefix(newline + 1U);
        }
    }

    [[nodiscard]] bool ready() const noexcept { return ready_; }

private:
    // Pinned OpenVPN's --machine-readable-output writes Unix seconds, a
    // six-digit fraction, hexadecimal flags, and the complete message body.
    // The successful initialization record uses exactly M_INFO (1).
    static constexpr std::string_view ReadyMessage = " 1 Initialization Sequence Completed";
    static constexpr std::size_t MaximumSecondsDigits = 19U;
    static constexpr std::size_t FractionDigits = 6U;

    [[nodiscard]] static bool matches(std::string_view line) noexcept
    {
        if (!line.ends_with(ReadyMessage)) return false;
        line.remove_suffix(ReadyMessage.size());
        const auto dot = line.find('.');
        if (dot == 0U || dot > MaximumSecondsDigits || line.size() != dot + 1U + FractionDigits ||
            (dot > 1U && line.front() == '0') || line.front() == '-') return false;
        std::int64_t seconds = 0;
        const auto secondsEnd = line.data() + dot;
        const auto parsed = std::from_chars(line.data(), secondsEnd, seconds);
        return parsed.ec == std::errc{} && parsed.ptr == secondsEnd &&
            std::ranges::all_of(line.substr(dot + 1U), [](const char byte) {
                return byte >= '0' && byte <= '9';
            });
    }

    // Discard an oversized line through its newline so a suffix cannot be
    // interpreted as a fresh record when the next pipe read begins.
    std::array<char, MaximumSecondsDigits + 1U + FractionDigits + ReadyMessage.size()> line_{};
    std::size_t size_{0U};
    bool overflow_{false};
    bool ready_{false};
};

} // namespace devour::agent
