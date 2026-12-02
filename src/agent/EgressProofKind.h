#pragma once

#include <cstdint>

namespace devour::agent {

// The transport of the last successful bound reserve proof. Values are used
// in local agent IPC and diagnostics.
enum class EgressProofKind : std::uint8_t {
    None = 0,
    Https = 1,
    BoundUdpDns = 2,
};

} // namespace devour::agent
