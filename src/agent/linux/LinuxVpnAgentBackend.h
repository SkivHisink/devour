#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "agent/ProfileValidityLease.h"
#include "agent/VpnAdapter.h"
#include "agent/linux/LinuxPrivilegedAgentService.h"
#include "agent/linux/LinuxProfileValidityState.h"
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

// Protocol-neutral Linux system-bus backend. Platform runtimes remain behind
// IVpnAdapter; IPC, credential envelopes, two-phase response acknowledgement,
// and capability derivation stay identical for every registered engine.
class LinuxVpnAgentBackend final : public ILinuxPrivilegedAgentBackend {
public:
    LinuxVpnAgentBackend(
        std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
        std::shared_ptr<VpnAdapterRegistry> adapters,
        std::shared_ptr<IProfileValidityClock> clock = {},
        std::shared_ptr<ILinuxProfileValidityStore> validityStore = {},
        std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi = {});
    ~LinuxVpnAgentBackend() override;

    [[nodiscard]] LocalAgentWireResponse handle(
        const std::string& uniqueSender,
        LocalAgentWireRequest request) override;
    [[nodiscard]] bool acknowledge(
        const std::string& uniqueSender,
        const std::string& requestId) override;
    void abandon(
        const std::string& uniqueSender,
        const std::string& requestId) noexcept override;
    [[nodiscard]] bool shutdown() noexcept;

private:
    [[nodiscard]] LocalAgentWireResponse handleRequest(
        const std::string& uniqueSender, LocalAgentWireRequest request);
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
        LocalAgentWireRequest request);
    [[nodiscard]] LocalAgentWireResponse handleDisconnect(
        LocalAgentWireRequest request);
    // RAM traffic journal of the primary session (ROADMAP 18). Same polkit
    // action as session health: one primary session, one owner.
    [[nodiscard]] LocalAgentWireResponse handleTrafficJournal(
        std::unique_lock<std::mutex>& lock, LocalAgentWireRequest request);
    [[nodiscard]] LocalAgentSessionResult statusUnlocked() const;
    [[nodiscard]] std::optional<LocalAgentTunnelRoute> tunnelRouteUnlocked(std::unique_lock<std::mutex>& lock);
    [[nodiscard]] const AgentProfileCandidate* selectedCandidate(
        const LocalAgentSessionSelection& selection) const noexcept;
    [[nodiscard]] bool validateStage(
        const StageProfileRequest& request) const;
    [[nodiscard]] bool recoverAdapters() noexcept;
    void enforceValidityUnlocked() noexcept;
    void watchValidity() noexcept;

    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity_;
    std::shared_ptr<VpnAdapterRegistry> adapters_;
    std::shared_ptr<IProfileValidityClock> clock_;
    LinuxProfileValidityState validityState_;
    std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi_;
    mutable std::mutex mutex_;
    std::optional<StageProfileRequest> stagedProfile_;
    std::optional<ActiveInstance> active_;
    std::uint64_t activeGeneration_{0U};
    std::unordered_map<std::string, PendingOperation> pending_;
    std::optional<ProfileValidityLease> lease_;
    LocalAgentSessionError validityError_{LocalAgentSessionError::None};
    bool recoveryFailed_{false};
    bool stopped_{false};
    std::optional<std::uint64_t> diagnosticState_;
    std::optional<bool> diagnosticCleanup_;
    std::mutex watchdogMutex_;
    std::condition_variable watchdogWake_;
    std::atomic_bool watchdogStop_{false};
    std::thread watchdog_;
};

} // namespace devour::agent
