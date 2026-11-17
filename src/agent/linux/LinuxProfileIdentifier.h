#pragma once

#include <cstddef>
#include <string_view>

namespace devour::agent {

// Signed profile/device/candidate identifiers are semantic UUIDs, including
// deterministic UUIDv5. They are distinct from random UUIDv4 request IDs.
// Match the existing desktop session identifier contract: canonical lowercase,
// a defined UUID version and the RFC variant. Exact staged/envelope/journal
// identity checks remain the authority for these values.
[[nodiscard]] inline bool isCanonicalLinuxProfileIdentifier(
    const std::string_view value) noexcept
{
    if (value.size() != 36U) return false;
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return false;
        } else if (!((value[index] >= '0' && value[index] <= '9') ||
                     (value[index] >= 'a' && value[index] <= 'f'))) {
            return false;
        }
    }
    return value[14] >= '1' && value[14] <= '8' &&
        (value[19] == '8' || value[19] == '9' ||
         value[19] == 'a' || value[19] == 'b');
}

} // namespace devour::agent
