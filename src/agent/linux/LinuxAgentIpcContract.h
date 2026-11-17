#pragma once

#include <chrono>

namespace devour::agent {

// A tunnel engine may legitimately spend up to 60 seconds establishing an
// authenticated session. Keep the client call alive long enough for that
// bounded startup plus policy-routing, DNS, and two-phase commit overhead.
inline constexpr std::chrono::milliseconds LinuxAgentRequestTimeout{90000};

// The service accepts a slightly wider bounded horizon so transport and clock
// scheduling overhead cannot reject a production-sized client deadline.
inline constexpr std::chrono::milliseconds
    LinuxAgentMaximumDeadlineHorizon{120000};

static_assert(
    LinuxAgentRequestTimeout < LinuxAgentMaximumDeadlineHorizon,
    "the privileged-agent deadline horizon must exceed the client timeout");

} // namespace devour::agent
