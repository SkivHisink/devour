#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace devour::agent {

// Agent frames use definite-length arrays, integers, byte/text strings, null
// and booleans. Check their structure before entering the recursive decoder.
template <std::size_t MaximumArrayDepth>
[[nodiscard]] bool hasBoundedCborArray(const std::span<const std::uint8_t> frame,
    std::size_t remainingItems) noexcept
{
    if (frame.empty() || (frame.front() >> 5U) != 4U) return false;

    std::array<std::size_t, MaximumArrayDepth + 1U> children{1U};
    std::size_t depth = 0U;
    std::size_t offset = 0U;
    for (;;) {
        if (children[depth] == 0U) {
            if (depth == 0U) return offset == frame.size();
            --depth;
            continue;
        }
        if (offset == frame.size() || remainingItems == 0U) return false;
        --children[depth];
        --remainingItems;

        const auto initial = frame[offset++];
        const auto major = initial >> 5U;
        const auto additional = initial & 31U;
        if (major == 7) {
            if (additional < 20U || additional > 22U) return false;
            continue;
        }
        if (major > 4 || additional > 27U) return false;

        std::uint64_t argument = additional;
        if (additional >= 24U) {
            const auto argumentBytes = std::size_t{1} << (additional - 24U);
            if (argumentBytes > frame.size() - offset) return false;
            argument = 0U;
            for (std::size_t index = 0U; index < argumentBytes; ++index) {
                argument = (argument << 8U) | frame[offset++];
            }
        }
        if (major < 2) continue;
        if (argument > frame.size() - offset) return false;
        if (major == 4) {
            if (depth == MaximumArrayDepth || argument > remainingItems) return false;
            children[++depth] = static_cast<std::size_t>(argument);
        } else {
            offset += static_cast<std::size_t>(argument);
        }
    }
}

} // namespace devour::agent
