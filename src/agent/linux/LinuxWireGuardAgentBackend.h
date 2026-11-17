#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "agent/ProfileValidityLease.h"
#include "agent/linux/LinuxPrivilegedAgentService.h"
#include "agent/linux/LinuxWireGuardRuntime.h"
#include "agent/linux/LinuxProfileValidityState.h"
#include "agent/linux/LinuxTunnelRouteApi.h"

#include <chrono>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>

namespace devour::agent {

struct LinuxWireGuardAgentBackendConfiguration {
    std::string interfaceName{"rbwg0"};
    std::uint32_t firewallMark{51820U};
    std::uint32_t routingTable{51820U};
    std::chrono::seconds maximumHandshakeAge{300};
    std::function<std::int64_t()> nowUnixSeconds;
    std::shared_ptr<IProfileValidityClock> validityClock;
    std::shared_ptr<ILinuxProfileValidityStore> validityStore;
    std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi;
};

class LinuxWireGuardAgentBackend final
    : public ILinuxPrivilegedAgentBackend {
public:
    LinuxWireGuardAgentBackend(
        LinuxWireGuardAgentBackendConfiguration configuration,
        std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
        std::shared_ptr<ILinuxWireGuardRuntime> runtime);
    ~LinuxWireGuardAgentBackend() override;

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

    struct PendingOperation {
        PendingKind kind{PendingKind::StageProfile};
        std::string requestId;
        std::optional<StageProfileRequest> stagedProfile;
        std::optional<LocalAgentSessionSelection> selection;
        std::optional<ProfileValidityLease> lease;
        LocalAgentSessionError validityError{LocalAgentSessionError::None};
        bool committed{false};
    };

    [[nodiscard]] LocalAgentWireResponse handleStage(
        const std::string& uniqueSender,
        LocalAgentWireRequest request);
    [[nodiscard]] LocalAgentWireResponse handleConnect(
        const std::string& uniqueSender,
        LocalAgentWireRequest request);
    [[nodiscard]] LocalAgentWireResponse handleDisconnect(
        LocalAgentWireRequest request);
    [[nodiscard]] LocalAgentSessionResult statusUnlocked() const;
    [[nodiscard]] std::optional<LocalAgentTunnelRoute> tunnelRouteUnlocked(std::unique_lock<std::mutex>& lock);
    [[nodiscard]] std::optional<WireGuardConfiguration>
    selectedConfiguration(
        const LocalAgentSessionSelection& selection) const;
    [[nodiscard]] bool validateStage(
        const StageProfileRequest& request) const;
    [[nodiscard]] bool recoverRuntime() noexcept;
    void enforceValidityUnlocked() noexcept;
    void watchValidity() noexcept;

    LinuxWireGuardAgentBackendConfiguration configuration_;
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity_;
    std::shared_ptr<ILinuxWireGuardRuntime> runtime_;
    LinuxProfileValidityState validityState_;
    mutable std::mutex mutex_;
    std::optional<StageProfileRequest> stagedProfile_;
    std::optional<LocalAgentSessionSelection> activeSelection_;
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
