#pragma once

#ifdef _WIN32

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace devour::agent {

enum class WindowsUserspaceFirewallCleanupState : std::uint8_t {
    Absent, Removed, Refused, NativeFailure,
};

struct WindowsUserspaceFirewallCleanupResult {
    WindowsUserspaceFirewallCleanupState state{WindowsUserspaceFirewallCleanupState::Refused};
    std::uint32_t stage{0U};
    // The original HRESULT, represented without loss as an unsigned value.
    std::uint32_t nativeError{0U};
    std::uint32_t matchedRules{0U};
    [[nodiscard]] bool cleaned() const noexcept {
        return state == WindowsUserspaceFirewallCleanupState::Absent ||
            state == WindowsUserspaceFirewallCleanupState::Removed;
    }
};

// Read-only observations. They never confer removal authority on their own.
// Production enumerates the firewall under the privileged product identity.
struct WindowsUserspaceFirewallRuleEvidence {
    std::wstring name;
    std::wstring applicationName;
    std::int32_t direction{0};
    std::int32_t action{0};
    std::int32_t protocol{0};
};

// Narrow compatibility cleanup for the exact legacy sing-tun rule emitted by
// the installed managed Hysteria executable below the OS ProgramData known
// folder (not an environment variable or an arbitrary supplied root). Other sing-tun applications,
// arbitrary paths and same-name rules with different properties are refused.
[[nodiscard]] bool windowsUserspaceLegacyFirewallRuleEligible(
    std::wstring_view configuredEnginePath,
    const WindowsUserspaceFirewallRuleEvidence& evidence) noexcept;

// Optional housekeeping: callers record the bounded numeric result, but must
// not make the core installation depend on this permit-only legacy cleanup.
// No WFP provider, sublayer, filter or foreign firewall rule is removed.
[[nodiscard]] WindowsUserspaceFirewallCleanupResult cleanupWindowsUserspaceLegacyFirewallRule(
    const std::filesystem::path& configuredEnginePath) noexcept;

} // namespace devour::agent

#endif
