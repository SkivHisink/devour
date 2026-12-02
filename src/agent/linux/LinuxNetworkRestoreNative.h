#pragma once

#include "agent/linux/LinuxBaselineConnectivity.h"

#include <chrono>
#include <string>
#include <vector>

namespace devour::agent {

// Bind Restore's stop authorization to this systemd invocation and binary.
[[nodiscard]] bool recordLinuxAgentInvocation();

// Called once per new admission, before the backend creates tunnel state.
[[nodiscard]] bool recordLinuxPreConnectBaseline(std::chrono::steady_clock::time_point deadline);
// Compatibility path for teardown when no pre-connect snapshot exists.
[[nodiscard]] bool rememberLinuxBaselineNetwork(std::chrono::steady_clock::time_point deadline);
[[nodiscard]] bool forgetLinuxBaselineNetwork();

// Shared by authorized ordinary Stop and independent native Restore.
[[nodiscard]] std::vector<std::string> verifyLinuxBaselineNetwork(
    std::chrono::steady_clock::time_point deadline);

} // namespace devour::agent
