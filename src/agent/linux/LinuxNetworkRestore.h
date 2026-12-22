#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

enum class LinuxNetworkRestoreStage {
    Agent,
    Routing,
    JournalTable,
    Guards,
};

using LinuxNetworkRestoreWork = std::function<std::vector<std::string>(LinuxNetworkRestoreStage)>;

// Keep the blocking tables until all other native teardown has been attempted.
[[nodiscard]] std::vector<std::string> runLinuxNetworkRestoreStages(const LinuxNetworkRestoreWork& work);

[[nodiscard]] inline bool isLinuxNetworkRestoreGuard(std::string_view table) noexcept
{
    if (table == "devour_rbaw0" || table == "devour_rbxr0" || table == "devour_rbov0" ||
        table == "devour_u_hy2" || table == "devour_u_xray" || table == "devour_u_openvpn") {
        return true;
    }
    if (!table.starts_with("devour_rbwg")) return false;
    const auto suffix = table.substr(11U);
    if (suffix.empty() || suffix.size() > 2U || (suffix.size() == 2U && suffix.front() == '0')) return false;
    for (const char digit : suffix) {
        if (digit < '0' || digit > '9') return false;
    }
    return true;
}

#if defined(__linux__)
[[nodiscard]] bool linuxNetworkRestoreAllowsAgentStart() noexcept;
[[nodiscard]] bool linuxPackageHandoffAllowsConnect() noexcept;
[[nodiscard]] std::vector<std::string> restoreLinuxNetwork();
[[nodiscard]] bool retireLinuxStartupGuards();
[[nodiscard]] std::vector<std::string> retireLinuxLegacyUpgradeAgent();
[[nodiscard]] int migrateLinuxLegacyNetwork(bool firstStartOnly, std::vector<std::string> retirementDebt = {});
#endif

} // namespace devour::agent
