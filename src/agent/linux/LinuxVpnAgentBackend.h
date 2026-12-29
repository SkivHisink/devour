#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "agent/ProfileValidityLease.h"
#include "agent/VpnAdapter.h"
#include "agent/linux/LinuxPrivilegedAgentService.h"
#include "agent/linux/LinuxProfileValidityState.h"
#include "agent/linux/LinuxReadinessAdmission.h"
#include "agent/linux/LinuxTrafficJournal.h"
#include "agent/linux/LinuxTunnelRouteApi.h"

#include <memory>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>

namespace devour::agent {

enum class LinuxRecoveryState { Pending, Absent, Failed };

struct LinuxAdapterRecoveryResult {
    ProtocolEngineKind engine;
    LinuxRecoveryState adapter{LinuxRecoveryState::Pending};
    LinuxRecoveryState guard{LinuxRecoveryState::Pending};
};

struct LinuxRecoveryResult {
    std::vector<LinuxAdapterRecoveryResult> adapters;
    LinuxRecoveryState journalTable{LinuxRecoveryState::Pending};

    [[nodiscard]] bool complete() const noexcept;
};

// Protocol-neutral Linux system-bus backend. Platform runtimes remain behind
// IVpnAdapter; IPC, credential envelopes, two-phase response acknowledgement,
// and capability derivation stay identical for every registered engine.
class LinuxVpnAgentBackend final : public ILinuxPrivilegedAgentBackend {
public:
    enum class StartupRecovery { Immediate, Deferred };
    using ObserveJournalSession = std::function<std::optional<LinuxJournalSession>(
        ProtocolEngineKind, std::uint64_t generation, std::uint32_t interfaceIndex, VpnInstanceHandle)>;

    LinuxVpnAgentBackend(
        std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
        std::shared_ptr<VpnAdapterRegistry> adapters,
        std::shared_ptr<IProfileValidityClock> clock = {},
        std::shared_ptr<ILinuxProfileValidityStore> validityStore = {},
        std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi = {},
        std::unique_ptr<LinuxJournalObserver> journalObserver = {},
        ObserveJournalSession observeJournalSession = {},
        StartupRecovery startupRecovery = StartupRecovery::Immediate,
        std::chrono::milliseconds startupRecoveryBudget = LinuxStartupRecoveryBudget,
        std::chrono::milliseconds journalConsumerGrace = TrafficJournalConsumerGrace);
    ~LinuxVpnAgentBackend() override;

    // Production starts the recovery worker only after acquiring the bus name.
    void startRecovery(std::function<void()> startupRecovered = {}, bool startupPrerequisitesMet = true,
        std::function<bool()> retireStartupGuards = {});
    [[nodiscard]] LinuxStartupRecoveryPhase startupRecoveryPhase() const noexcept;
    [[nodiscard]] bool startupRecoveryPending() const noexcept
    { return startupRecoveryPhase() == LinuxStartupRecoveryPhase::Pending; }
    [[nodiscard]] bool startupRecoveryRetirementDue() const noexcept;
    [[nodiscard]] LocalAgentWireResponse handle(
        const std::string& uniqueSender,
        LocalAgentWireRequest request) override;
    [[nodiscard]] LocalAgentWireResponse connect(const std::string& uniqueSender,
        LocalAgentWireRequest request, const AdmitConnect& admit) override;
    [[nodiscard]] LocalAgentSessionResult releaseOwnerResources(bool begin) override;
    [[nodiscard]] LocalAgentSessionResult releaseUnownedProtection() override;
    void setConnectRetired(std::function<void()> retired) override;
    [[nodiscard]] LinuxRecoveryResult recoveryResult() const;
    [[nodiscard]] bool acknowledge(
        const std::string& uniqueSender,
        const std::string& requestId) override;
    void abandon(
        const std::string& uniqueSender,
        const std::string& requestId) noexcept override;
    [[nodiscard]] bool shutdown() noexcept;

private:
    [[nodiscard]] LocalAgentWireResponse handleRequest(
        const std::string& uniqueSender, LocalAgentWireRequest request, const AdmitConnect& admit = {});
    void recordSessionStateUnlocked() noexcept;
    void recordCleanupUnlocked(bool succeeded) noexcept;
    enum class PendingKind {
        StageProfile,
        Connect,
    };

    struct ActiveInstance {
        LocalAgentSessionSelection selection;
        std::shared_ptr<IVpnAdapter> adapter;
        VpnInstanceHandle handle{InvalidVpnInstanceHandle};
        std::string sender;
        std::optional<std::uint32_t> ownerUid;
        std::shared_ptr<LinuxReadinessAdmission> readiness;
        LinuxAgentClock::time_point readinessFallbackDeadline{};
        std::optional<std::uint64_t> readinessDeadlineMs;
        bool readinessExpired{false};
    };

    struct PendingOperation {
        PendingKind kind{PendingKind::StageProfile};
        std::string requestId;
        std::optional<StageProfileRequest> stagedProfile;
        std::optional<ActiveInstance> instance;
        std::optional<ProfileValidityLease> lease;
        LocalAgentSessionError validityError{LocalAgentSessionError::None};
    };

    [[nodiscard]] LocalAgentWireResponse handleStage(
        const std::string& uniqueSender,
        LocalAgentWireRequest request);
    [[nodiscard]] LocalAgentWireResponse handleConnect(
        const std::string& uniqueSender,
        LocalAgentWireRequest request, const AdmitConnect& admit);
    [[nodiscard]] LocalAgentWireResponse handleDisconnect(
        const std::string& uniqueSender, LocalAgentWireRequest request);
    // The D-Bus service has authorized the journal's owner or an administrator.
    [[nodiscard]] LocalAgentWireResponse handleTrafficJournal(LocalAgentWireRequest request);
    void refreshTrafficJournalUnlocked() noexcept;
    [[nodiscard]] bool retireTrafficJournalUnlocked() noexcept;
    [[nodiscard]] LocalAgentSessionResult statusUnlocked() const;
    [[nodiscard]] LocalAgentSessionResult releaseIdleProtection();
    [[nodiscard]] std::optional<LocalAgentTunnelRoute> tunnelRouteUnlocked(std::unique_lock<std::mutex>& lock);
    [[nodiscard]] const AgentProfileCandidate* selectedCandidate(
        const LocalAgentSessionSelection& selection) const noexcept;
    [[nodiscard]] bool canRenewActiveLease(const StageProfileRequest& request) const;
    [[nodiscard]] bool validateStage(
        const StageProfileRequest& request) const;
    void scheduleRecoveryUnlocked() noexcept;
    void recoverResourcesUnlocked() noexcept;
    [[nodiscard]] LocalAgentSessionResult ownerReleaseStatusUnlocked() const;
    [[nodiscard]] bool recoveryRequired() const noexcept { return recovering_ || recoveryFailed_; }
    void enforceValidityUnlocked() noexcept;
    void watchValidity() noexcept;
    void watchReadiness(std::stop_token stop) noexcept;
    void acceptReadinessUnlocked(const VpnAdapterHealth& health) noexcept;
    void expireReadinessUnlocked() noexcept;

    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity_;
    std::shared_ptr<VpnAdapterRegistry> adapters_;
    std::shared_ptr<IProfileValidityClock> clock_;
    LinuxProfileValidityState validityState_;
    std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi_;
    std::unique_ptr<LinuxJournalObserver> journalObserver_;
    ObserveJournalSession observeJournalSession_;
    const std::chrono::milliseconds journalConsumerGrace_;
    std::optional<LinuxAgentClock::time_point> journalRequestedAt_;
    mutable std::mutex mutex_;
    std::optional<StageProfileRequest> stagedProfile_;
    std::optional<ActiveInstance> active_;
    std::uint64_t activeGeneration_{0U};
    std::unordered_map<std::string, PendingOperation> pending_;
    std::optional<ProfileValidityLease> lease_;
    LocalAgentSessionError validityError_{LocalAgentSessionError::None};
    bool recoveryFailed_{false};
    bool validityCleanupScheduled_{false};
    bool guardsRetained_{false};
    bool recovering_{false};
    LinuxRecoveryResult recovery_;
    LinuxAgentClock::time_point nextRecovery_{};
    std::chrono::milliseconds recoveryBackoff_{250};
    bool stopped_{false};
    std::optional<std::uint64_t> diagnosticState_;
    std::optional<bool> diagnosticCleanup_;
    std::mutex watchdogMutex_;
    std::condition_variable watchdogWake_;
    std::atomic_bool watchdogStop_{false};
    const std::chrono::milliseconds startupRecoveryBudget_;
    std::atomic<LinuxAgentClock::time_point> startupRecoveryDeadline_{LinuxAgentClock::time_point::max()};
    mutable std::atomic<LinuxStartupRecoveryPhase> startupRecoveryPhase_{LinuxStartupRecoveryPhase::Pending};
    std::function<void()> connectRetired_;
    std::function<void()> startupRecovered_;
    std::function<bool()> retireStartupGuards_;
    bool startupPrerequisitesMet_{true};
    bool startupRecoveryStarted_{false};
    std::thread watchdog_;
    std::condition_variable_any readinessWake_;
    std::jthread readinessWorker_;
};

} // namespace devour::agent
