#pragma once

#include <cstdint>

namespace devour::agent {

enum class LocalAgentNameRulesDnsState : std::uint8_t {
    Unavailable = 0,
    Active = 1,
    PausedDnsUnavailable = 2,
    ProtectedDnsUnavailable = 3,
};

} // namespace devour::agent
