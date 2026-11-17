#pragma once

#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>

namespace devour::agent {

struct LinuxAmneziaWireGuardDeviceApiConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::string interfaceName{
        std::string(LinuxAmneziaWireGuardInterfaceName)};
    std::chrono::milliseconds startupTimeout{20000};
    std::chrono::milliseconds uapiTimeout{3000};
};

[[nodiscard]] bool isValidLinuxAmneziaWireGuardDeviceApiConfiguration(
    const LinuxAmneziaWireGuardDeviceApiConfiguration& configuration)
    noexcept;

// Parses only public operational state. Private and preshared key fields are
// validated in place inside the secret-owned response and are never decoded
// into the returned snapshot.
[[nodiscard]] std::optional<LinuxWireGuardDeviceSnapshot>
parseLinuxAmneziaWireGuardUapiSnapshot(
    const std::string& interfaceName,
    const profile::SecretBytes& response) noexcept;

[[nodiscard]] std::shared_ptr<ILinuxAmneziaWireGuardDeviceApi>
makeLinuxAmneziaWireGuardDeviceApi(
    LinuxAmneziaWireGuardDeviceApiConfiguration configuration,
    std::shared_ptr<ILinuxUserspaceProcessApi> process);

} // namespace devour::agent
