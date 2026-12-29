#pragma once

#include "agent/linux/LinuxTrafficJournal.h"

#include "agent/VpnAdapter.h"
#include "agent/linux/LinuxReadinessAdmission.h"
#include "agent/TypedProtocolConfigurations.h"
#include "agent/WireGuardConfiguration.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

enum class LinuxUserspaceEndpointTransport : std::uint8_t {
    Udp = 1U,
    Tcp = 2U,
};

struct LinuxUserspaceTunnelPlan {
    std::string guardId;
    std::string interfaceName;
    WireGuardEndpoint endpoint;
    LinuxUserspaceEndpointTransport transport{
        LinuxUserspaceEndpointTransport::Udp};
    std::uint16_t mtu{0U};
    // Device routing rules (ROADMAP 19): the engine's direct outbound leaves
    // with this socket mark (setting it needs CAP_NET_ADMIN). Nonzero adds an
    // output permit for it, like the WireGuard guard's mark rule; 0 = none.
    std::uint32_t directMark{0U};
    bool excludeLan{false};
    bool killSwitchRequested{true};

    [[nodiscard]] bool operator==(
        const LinuxUserspaceTunnelPlan&) const noexcept = default;
};

[[nodiscard]] bool isCanonicalLinuxUserspaceGuardId(
    std::string_view value) noexcept;
[[nodiscard]] bool isCanonicalLinuxTunnelInterfaceName(
    std::string_view value) noexcept;
[[nodiscard]] bool isValidLinuxUserspaceTunnelPlan(
    const LinuxUserspaceTunnelPlan& plan) noexcept;

enum class LinuxUserspaceReadyLogFormat : std::uint8_t { Marker, OpenVpnMachineReadable };

struct LinuxUserspaceProcessConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::vector<std::string> arguments;
    // Some engines infer their parser solely from the path suffix. The
    // process API replaces /proc/self/fd/3 with a root-private symlink having
    // this suffix; the configuration bytes remain in the sealed memfd.
    std::string configurationFileExtension;
    std::vector<std::string> readyLogMarkers;
    LinuxUserspaceReadyLogFormat readyLogFormat{LinuxUserspaceReadyLogFormat::Marker};
    std::chrono::milliseconds startupTimeout{20000};
    bool readyImpliesAuthenticated{false};
    // Optional fixed engine log message that reports an owned response
    // through the entry (Xray's observatory probe). Once a complete line
    // carries it (see isLinuxUserspaceAuthenticationLogLine), this process
    // counts as authenticated. Empty = no such evidence.
    std::string authenticatedLogMessage;
    std::string failedProbeLogMessage;
    // The native launcher exclusively creates and marks this TUN before exec.
    std::string ownedTunnelInterface{};
    std::size_t maximumConfigurationBytes{MaximumTypedProtocolConfigurationBytes};
    std::string xrayReadinessSocket{};
};

[[nodiscard]] bool isValidLinuxUserspaceProcessConfiguration(
    const LinuxUserspaceProcessConfiguration& configuration) noexcept;

// One complete engine log line (without its newline) proves `message` only
// when the message starts the line text, after at most a Go log timestamp
// "YYYY/MM/DD HH:MM:SS[.frac] ", and is followed by a bare decimal duration
// and nothing else. Text embedded later in a line (e.g. a sniffed domain in
// an access record) never matches.
[[nodiscard]] bool isLinuxUserspaceAuthenticationLogLine(
    std::string_view line, std::string_view message) noexcept;

[[nodiscard]] std::string_view linuxUserspaceProbeFailureDetail(
    std::string_view line, std::string_view message) noexcept;

struct LinuxUserspaceProcessStart {
    std::uint64_t token{0U};

    [[nodiscard]] bool started() const noexcept { return token != 0U; }
};

struct LinuxUserspaceProcessHealth {
    bool alive{false};
    bool ready{false};
    bool authenticated{false};
    bool recentProbeSuccess{false};
    bool confirmedProbeFailure{false};
};

// The system implementation validates an exact root-owned executable identity,
// passes the secret configuration through a sealed anonymous descriptor, and
// contains the child process in the agent's systemd control group. Arguments
// and logs are deliberately non-secret parts of this contract.
class ILinuxUserspaceProcessApi {
public:
    [[nodiscard]] virtual std::optional<LinuxUserspaceProcessStart> start(
        const LinuxUserspaceProcessConfiguration& configuration,
        profile::SecretBytes secretConfiguration) = 0;
    [[nodiscard]] virtual bool stop(std::uint64_t token) noexcept = 0;
    [[nodiscard]] virtual bool stopAll() noexcept = 0;
    // Emergency deadline revocation while the native output barrier cannot
    // be repaired. Suspend execution without closing the engine-owned TUN;
    // only normal protected cleanup may subsequently dispose of the process.
    [[nodiscard]] virtual bool quiesce(std::uint64_t token) noexcept
    {
        static_cast<void>(token);
        return false;
    }
    [[nodiscard]] virtual bool quiesceAll() noexcept { return false; }
    [[nodiscard]] virtual LinuxUserspaceProcessHealth health(
        std::uint64_t token) noexcept = 0;
    [[nodiscard]] virtual std::uint32_t trafficJournalProcess() noexcept { return 0U; }
    virtual ~ILinuxUserspaceProcessApi() = default;
};

// A separate userspace rule set is used instead of changing the version-1
// WireGuard nftables/journal contract. The endpoint transport is explicit, so
// TCP-based Xray/OpenVPN paths cannot accidentally inherit a UDP exception.
class ILinuxUserspaceLeakGuardApi {
public:
    [[nodiscard]] virtual bool install(
        const LinuxUserspaceTunnelPlan& plan) = 0;
    // Repair only this engine's guard without invoking admission handover.
    [[nodiscard]] virtual bool repair(const LinuxUserspaceTunnelPlan& plan) { return install(plan); }
    [[nodiscard]] virtual bool observe(
        const LinuxUserspaceTunnelPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(
        const LinuxUserspaceTunnelPlan& plan) = 0;
    virtual ~ILinuxUserspaceLeakGuardApi() = default;
};

struct LinuxTunnelInterfaceSnapshot {
    std::string interfaceName;
    std::uint64_t interfaceIndex{0U};
    std::uint16_t mtu{0U};
    bool up{false};
    std::uint64_t receiveBytes{0U};
    std::uint64_t transmitBytes{0U};
};

class ILinuxTunnelInterfaceApi {
public:
    [[nodiscard]] virtual std::optional<LinuxTunnelInterfaceSnapshot>
    observe(const std::string& interfaceName) noexcept = 0;
    [[nodiscard]] virtual bool remove(
        const std::string& interfaceName) noexcept = 0;
    virtual ~ILinuxTunnelInterfaceApi() = default;
};

// Some engines (for example Xray's TUN inbound) only create a TUN device and
// require the host to own addresses, policy routes, and DNS. Implementations
// must be idempotent because the same plan is used for crash recovery.
class ILinuxUserspaceNetworkApi {
public:
    [[nodiscard]] virtual bool prepareLink(const LinuxUserspaceTunnelPlan&) { return true; }
    [[nodiscard]] virtual bool apply(
        const LinuxUserspaceTunnelPlan& plan) = 0;
    [[nodiscard]] virtual bool observe(
        const LinuxUserspaceTunnelPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(
        const LinuxUserspaceTunnelPlan& plan) = 0;
    virtual ~ILinuxUserspaceNetworkApi() = default;
};

enum class LinuxUserspaceRuntimePhase : std::uint8_t {
    Prepared = 1U,
    GuardInstalled = 2U,
    ProcessStarted = 3U,
    NetworkConfigured = 4U,
    Verified = 5U,
    ProtectedIdle = 6U,
};

struct LinuxUserspaceRuntimeJournalRecord {
    std::string candidateId;
    LinuxUserspaceRuntimePhase phase{LinuxUserspaceRuntimePhase::Prepared};
    LinuxUserspaceTunnelPlan plan;

    [[nodiscard]] bool operator==(
        const LinuxUserspaceRuntimeJournalRecord&) const noexcept = default;
};

[[nodiscard]] bool isValidLinuxUserspaceRuntimeJournalRecord(
    const LinuxUserspaceRuntimeJournalRecord& record) noexcept;

enum class LinuxUserspaceRuntimeJournalError {
    None,
    NotFound,
    InvalidRecord,
    Conflict,
    StorageFailure,
};

struct LinuxUserspaceRuntimeJournalLoad {
    std::vector<LinuxUserspaceRuntimeJournalRecord> records;
    LinuxUserspaceRuntimeJournalError error{
        LinuxUserspaceRuntimeJournalError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == LinuxUserspaceRuntimeJournalError::None;
    }
};

// Production implementations seal a dedicated RBUT0001 record. No protocol
// credential or rendered engine configuration is journaled.
class ILinuxUserspaceRuntimeJournal {
public:
    [[nodiscard]] virtual LinuxUserspaceRuntimeJournalLoad load() = 0;
    [[nodiscard]] virtual LinuxUserspaceRuntimeJournalError save(
        const LinuxUserspaceRuntimeJournalRecord& record) = 0;
    [[nodiscard]] virtual LinuxUserspaceRuntimeJournalError clear(
        const std::string& guardId) = 0;
    virtual ~ILinuxUserspaceRuntimeJournal() = default;
};

// Common single-instance transaction used by userspace TUN engines. Protocol
// wrappers render their own configuration and supply an exact endpoint/transport
// plan, while this class owns fail-closed ordering and crash recovery.
class LinuxUserspaceTunnelRuntime final {
public:
    LinuxUserspaceTunnelRuntime(
        LinuxUserspaceTunnelPlan planTemplate,
        LinuxUserspaceProcessConfiguration processConfiguration,
        std::shared_ptr<ILinuxUserspaceProcessApi> process,
        std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
        std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
        std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
        std::shared_ptr<ILinuxUserspaceNetworkApi> network = {});
    ~LinuxUserspaceTunnelRuntime();

    [[nodiscard]] std::size_t capacity() const noexcept;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        const WireGuardEndpoint& endpoint,
        LinuxUserspaceEndpointTransport transport,
        std::uint16_t mtu,
        profile::SecretBytes secretConfiguration,
        std::uint32_t directMark = 0U,
        bool excludeLan = false,
        std::string_view xrayReadinessSocket = {});
    [[nodiscard]] VpnAdapterResult stop(
        VpnInstanceHandle handle) noexcept;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept;
    [[nodiscard]] VpnAdapterResult recover() noexcept;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept;
    [[nodiscard]] std::vector<VpnInstanceDescriptor> instances() const;
    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> interfaceIndex(
        VpnInstanceHandle handle) const noexcept;
    [[nodiscard]] std::optional<LinuxJournalUnderlay> trafficJournalUnderlay(
        VpnInstanceHandle handle) const noexcept;
    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept;
    [[nodiscard]] bool journalHealthy() const noexcept;
    [[nodiscard]] bool recoveryRequired() const noexcept;

private:
    struct ActiveInstance {
        VpnInstanceDescriptor descriptor;
        LinuxUserspaceTunnelPlan plan;
        std::uint64_t processToken{0U};
        std::shared_ptr<LinuxReadinessAdmission> readiness;
        bool networkAdmitted{false};
        // Sticky for this binding, including cleanup failures which preserve
        // its process/token and journal. A revoked binding cannot be healthy.
        bool cleanupRequired{false};
    };

    [[nodiscard]] bool persist(
        const LinuxUserspaceRuntimeJournalRecord& record) noexcept;
    [[nodiscard]] bool cleanupPlan(
        const LinuxUserspaceTunnelPlan& plan,
        std::uint64_t processToken,
        const std::string& candidateId) noexcept;
    [[nodiscard]] VpnAdapterResult stopLocked() noexcept;
    [[nodiscard]] bool recoverLocked() noexcept;
    void loadJournalLocked() noexcept;

    LinuxUserspaceTunnelPlan planTemplate_;
    LinuxUserspaceProcessConfiguration processConfiguration_;
    std::shared_ptr<ILinuxUserspaceProcessApi> process_;
    std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard_;
    std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi_;
    std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal_;
    std::shared_ptr<ILinuxUserspaceNetworkApi> network_;
    mutable std::mutex mutex_;
    std::optional<ActiveInstance> active_;
    std::vector<LinuxUserspaceRuntimeJournalRecord> recovered_;
    std::vector<LinuxUserspaceRuntimeJournalRecord> retainedGuards_;
    VpnInstanceHandle nextHandle_{1U};
    bool journalHealthy_{false};
    bool journalWritePending_{false};
};

} // namespace devour::agent
