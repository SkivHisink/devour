#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <memory>
#include <filesystem>
#include <string_view>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxUserspaceProcessApi>
makeLinuxUserspaceProcessApi();

[[nodiscard]] bool verifyLinuxUserspaceExecutableIdentity(
    const std::filesystem::path& executablePath,
    std::string_view expectedSha256) noexcept;

} // namespace devour::agent

#endif
