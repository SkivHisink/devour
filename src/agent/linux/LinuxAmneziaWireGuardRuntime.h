#pragma once

#include "agent/linux/LinuxTrafficJournal.h"

#include "agent/TypedProtocolConfigurations.h"
#include "agent/linux/LinuxWireGuardRuntime.h"

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace devour::agent {

inline constexpr std::string_view LinuxAmneziaWireGuardInterfaceName =
    "rbaw0";
inline constexpr std::uint32_t LinuxAmneziaWireGuardFirewallMark = 51802U;
inline constexpr std::uint32_t LinuxAmneziaWireGuardRoutingTable = 51802U;

// The production implementation owns one exact-pinned amneziawg-go process
// and talks to /var/run/amneziawg/<interface>.sock directly. No command-line
// tool or quick-config file crosses this boundary.
class ILinuxAmneziaWireGuardDeviceApi {
public:
    [[nodiscard]] virtual bool createInterface(
        const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool applyConfiguration(
        const std::string& interfaceName,
        std::uint32_t firewallMark,
        const WireGuardEndpoint& resolvedEndpoint,
        const AmneziaWireGuardConfiguration& configuration) = 0;
    [[nodiscard]] virtual bool setPeerKeepalive(const std::string&,
        const std::array<std::uint8_t, WireGuardKeyBytes>&, std::uint16_t) { return false; }
    [[nodiscard]] virtual std::optional<LinuxWireGuardDeviceSnapshot>
    observe(const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool clearConfiguration(
        const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool removeInterface(
        const std::string& interfaceName) = 0;
    virtual ~ILinuxAmneziaWireGuardDeviceApi() = default;
};

class ILinuxAmneziaWireGuardRuntime {
public:
    [[nodiscard]] virtual bool prepare(
        std::string sessionId,
        const AmneziaWireGuardConfiguration& configuration,
        std::string interfaceName,
        std::uint32_t firewallMark,
        std::uint32_t routingTable) = 0;
    [[nodiscard]] virtual bool commit(const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool abandon(const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool disconnect(const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool releaseProtection() noexcept { return false; }
    [[nodiscard]] virtual bool reloadRecoveryJournal() noexcept { return journalHealthy(); }
    [[nodiscard]] virtual LinuxWireGuardNativeHealth health(
        const std::string& interfaceName,
        std::int64_t nowUnixSeconds,
        std::chrono::seconds maximumHandshakeAge) noexcept = 0;
    [[nodiscard]] virtual bool journalHealthy() const noexcept = 0;
    [[nodiscard]] virtual bool recoveryRequired() const noexcept = 0;
    [[nodiscard]] virtual std::vector<std::string>
    pendingInterfaces() const = 0;
    virtual ~ILinuxAmneziaWireGuardRuntime() = default;
};

class LinuxAmneziaWireGuardRuntime final
    : public ILinuxAmneziaWireGuardRuntime {
public:
    LinuxAmneziaWireGuardRuntime(
        std::shared_ptr<ILinuxAmneziaWireGuardDeviceApi> device,
        std::shared_ptr<ILinuxNftablesLeakGuardApi> leakGuard,
        std::shared_ptr<ILinuxNetworkConfigurationApi> network,
        std::shared_ptr<ILinuxWireGuardRuntimeJournal> journal);

    [[nodiscard]] bool prepare(
        std::string sessionId,
        const AmneziaWireGuardConfiguration& configuration,
        std::string interfaceName,
        std::uint32_t firewallMark,
        std::uint32_t routingTable) override;
    [[nodiscard]] bool commit(const std::string& interfaceName) override;
    [[nodiscard]] bool abandon(const std::string& interfaceName) override;
    [[nodiscard]] bool disconnect(const std::string& interfaceName) override;
    [[nodiscard]] bool releaseProtection() noexcept override;
    [[nodiscard]] bool reloadRecoveryJournal() noexcept override;
    [[nodiscard]] LinuxWireGuardNativeHealth health(
        const std::string& interfaceName,
        std::int64_t nowUnixSeconds,
        std::chrono::seconds maximumHandshakeAge) noexcept override;
    [[nodiscard]] bool journalHealthy() const noexcept override;
    [[nodiscard]] bool recoveryRequired() const noexcept override;
    [[nodiscard]] std::vector<std::string>
    pendingInterfaces() const override;

    [[nodiscard]] std::optional<LinuxJournalUnderlay> trafficJournalUnderlay() const noexcept;

private:
    struct Leg {
        LinuxWireGuardRuntimeJournalRecord record;
        std::shared_ptr<LinuxReadinessAdmission> readiness;
        // A recovered journal cannot reconstruct this live generation binding.
        std::uint16_t boundListenPort{0U};
        bool networkAdmitted{false};
        bool bootstrapKeepalive{false};
        bool recovered{false};
        bool cleanupRequired{false};
    };

    [[nodiscard]] Leg* findLeg(const std::string& interfaceName) noexcept;
    [[nodiscard]] const Leg* findLeg(
        const std::string& interfaceName) const noexcept;
    [[nodiscard]] bool persistPhase(
        Leg& leg, LinuxWireGuardRuntimePhase phase) noexcept;
    [[nodiscard]] bool topologyExact(
        Leg& leg, bool bindListenPort = false) noexcept;
    [[nodiscard]] bool cleanup(Leg& leg) noexcept;
    [[nodiscard]] bool reloadRecoveryJournalUnlocked() noexcept;

    std::shared_ptr<ILinuxAmneziaWireGuardDeviceApi> device_;
    std::shared_ptr<ILinuxNftablesLeakGuardApi> leakGuard_;
    std::shared_ptr<ILinuxNetworkConfigurationApi> network_;
    std::shared_ptr<ILinuxWireGuardRuntimeJournal> journal_;
    mutable std::mutex mutex_;
    std::vector<Leg> legs_;
    std::vector<LinuxWireGuardRuntimeJournalRecord> retainedGuards_;
    bool journalHealthy_{false};
    std::uint64_t mutationGeneration_{0U};
};

} // namespace devour::agent
