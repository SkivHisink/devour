#pragma once

#include "agent/linux/LinuxTrafficJournal.h"
#include "agent/linux/LinuxReadinessAdmission.h"

#include "agent/WireGuardConfiguration.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

struct LinuxWireGuardNetworkPlan {
    std::string interfaceName;
    std::uint32_t firewallMark{0U};
    std::uint32_t routingTable{0U};
    std::uint16_t listenPort{0U};
    std::uint16_t mtu{0U};
    std::array<std::uint8_t, WireGuardKeyBytes> peerPublicKey{};
    WireGuardEndpoint endpoint;
    bool configureInterfaceAddresses{true};
    std::vector<WireGuardIpPrefix> interfaceAddresses;
    std::vector<WireGuardIpAddress> dnsServers;
    std::vector<WireGuardIpPrefix> routes;
    bool killSwitchRequested{true};

    [[nodiscard]] bool operator==(
        const LinuxWireGuardNetworkPlan&) const noexcept = default;
};

[[nodiscard]] bool isCanonicalLinuxWireGuardInterfaceName(
    std::string_view value) noexcept;

// Host-managed userspace TUN engines share the same strict address/policy-route
// implementation. Their fixed names map to disjoint policy-rule ranges.
[[nodiscard]] bool isCanonicalLinuxManagedTunnelInterfaceName(
    std::string_view value) noexcept;

[[nodiscard]] bool isValidLinuxWireGuardNetworkPlan(
    const LinuxWireGuardNetworkPlan& plan) noexcept;

[[nodiscard]] std::optional<LinuxWireGuardNetworkPlan>
makeLinuxWireGuardNetworkPlan(
    const WireGuardConfiguration& configuration,
    std::string interfaceName,
    std::uint32_t firewallMark,
    std::uint32_t routingTable) noexcept;

enum class LinuxWireGuardRuntimePhase : std::uint8_t {
    Prepared = 1U,
    GuardInstalled = 2U,
    InterfaceCreated = 3U,
    DeviceConfigured = 4U,
    NetworkConfigured = 5U,
    Verified = 6U,
    Committed = 7U,
    ProtectedIdle = 8U,
};

struct LinuxWireGuardRuntimeJournalRecord {
    std::string sessionId;
    LinuxWireGuardRuntimePhase phase{
        LinuxWireGuardRuntimePhase::Prepared};
    LinuxWireGuardNetworkPlan plan;

    [[nodiscard]] bool operator==(
        const LinuxWireGuardRuntimeJournalRecord&) const noexcept = default;
};

[[nodiscard]] bool isValidLinuxWireGuardRuntimeJournalRecord(
    const LinuxWireGuardRuntimeJournalRecord& record) noexcept;

enum class LinuxWireGuardRuntimeJournalError {
    None,
    NotFound,
    InvalidRecord,
    Conflict,
    StorageFailure,
};

struct LinuxWireGuardRuntimeJournalLoad {
    std::vector<LinuxWireGuardRuntimeJournalRecord> records;
    LinuxWireGuardRuntimeJournalError error{
        LinuxWireGuardRuntimeJournalError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == LinuxWireGuardRuntimeJournalError::None;
    }
};

// The production implementation must seal each serialized record with
// RBLJ0001 before a root-owned descriptor-relative durable write. The runtime
// sees typed records only so plaintext keys never enter this journal contract.
class ILinuxWireGuardRuntimeJournal {
public:
    [[nodiscard]] virtual LinuxWireGuardRuntimeJournalLoad load() = 0;
    [[nodiscard]] virtual LinuxWireGuardRuntimeJournalError save(
        const LinuxWireGuardRuntimeJournalRecord& record) = 0;
    [[nodiscard]] virtual LinuxWireGuardRuntimeJournalError clear(
        const std::string& interfaceName) = 0;
    virtual ~ILinuxWireGuardRuntimeJournal() = default;
};

[[nodiscard]] std::optional<std::vector<LinuxWireGuardRuntimeJournalRecord>>
readLinuxWireGuardRecoveryJournal(ILinuxWireGuardRuntimeJournal& journal,
    std::string_view requiredInterface = {}) noexcept;

struct LinuxWireGuardDeviceSnapshot {
    std::string interfaceName;
    std::uint32_t firewallMark{0U};
    std::uint16_t listenPort{0U};
    std::array<std::uint8_t, WireGuardKeyBytes> peerPublicKey{};
    WireGuardEndpoint endpoint;
    std::vector<WireGuardIpPrefix> allowedNetworks;
    std::int64_t latestHandshakeUnixSeconds{0};
    std::uint64_t receiveBytes{0U};
    std::uint64_t transmitBytes{0U};
};

// Native implementation: RTM_NEWLINK for a WireGuard link plus the official
// WG_GENL_NAME/WG_CMD_SET_DEVICE and GET_DEVICE generic-netlink UAPI. It must
// never return or journal WGDEVICE_A_PRIVATE_KEY or a preshared key.
class ILinuxWireGuardNetlinkApi {
public:
    [[nodiscard]] virtual bool createInterface(
        const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool applyConfiguration(
        const std::string& interfaceName,
        std::uint32_t firewallMark,
        const WireGuardConfiguration& configuration) = 0;
    [[nodiscard]] virtual bool setPeerKeepalive(const std::string&,
        const std::array<std::uint8_t, WireGuardKeyBytes>&, std::uint16_t) { return false; }
    [[nodiscard]] virtual std::optional<LinuxWireGuardDeviceSnapshot>
    observe(const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool clearConfiguration(
        const std::string& interfaceName) = 0;
    [[nodiscard]] virtual bool removeInterface(
        const std::string& interfaceName) = 0;
    virtual ~ILinuxWireGuardNetlinkApi() = default;
};

// Native implementation must submit one atomic nftables transaction. The
// endpoint exemption and fail-closed output guard are one inseparable unit.
class ILinuxNftablesLeakGuardApi {
public:
    [[nodiscard]] virtual bool install(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    // Cleanup may repair this guard before its native tunnel is withdrawn.
    // Implementations with admission handover must leave other guards intact.
    [[nodiscard]] virtual bool repair(const LinuxWireGuardNetworkPlan& plan) { return install(plan); }
    [[nodiscard]] virtual bool observe(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    virtual ~ILinuxNftablesLeakGuardApi() = default;
};

// Addresses, MTU, policy routes, endpoint bypass route, and resolver state are
// applied without shelling out. Removal must be idempotent and must not remove
// foreign state.
class ILinuxNetworkConfigurationApi {
public:
    // Enables the owned link without addresses, routing rules or resolver changes.
    [[nodiscard]] virtual bool prepareLink(const LinuxWireGuardNetworkPlan&) { return false; }
    [[nodiscard]] virtual bool apply(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool observe(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    virtual ~ILinuxNetworkConfigurationApi() = default;
};

struct LinuxWireGuardNativeHealth {
    bool ready{false};
    bool deviceExact{false};
    bool networkExact{false};
    bool leakGuardExact{false};
    bool handshakeFresh{false};
    bool hardFailure{false};
    std::uint64_t receiveBytes{0U};
    std::uint64_t transmitBytes{0U};
};

[[nodiscard]] LinuxWireGuardNativeHealth evaluateLinuxWireGuardNativeHealth(
    const LinuxWireGuardNetworkPlan& expected,
    const std::optional<LinuxWireGuardDeviceSnapshot>& device,
    bool networkExact,
    bool leakGuardExact,
    std::int64_t nowUnixSeconds,
    std::chrono::seconds maximumHandshakeAge) noexcept;

class ILinuxWireGuardRuntime {
public:
    [[nodiscard]] virtual bool prepare(
        std::string sessionId,
        const WireGuardConfiguration& configuration,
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
    virtual ~ILinuxWireGuardRuntime() = default;
};

class LinuxWireGuardRuntime final : public ILinuxWireGuardRuntime {
public:
    LinuxWireGuardRuntime(
        std::shared_ptr<ILinuxWireGuardNetlinkApi> netlink,
        std::shared_ptr<ILinuxNftablesLeakGuardApi> leakGuard,
        std::shared_ptr<ILinuxNetworkConfigurationApi> network,
        std::shared_ptr<ILinuxWireGuardRuntimeJournal> journal);

    [[nodiscard]] bool prepare(
        std::string sessionId,
        const WireGuardConfiguration& configuration,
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
        // Kernel-selected port belongs only to this live generation. Recovered
        // journal records must be cleaned, never rebound into an active leg.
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

    std::shared_ptr<ILinuxWireGuardNetlinkApi> netlink_;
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
