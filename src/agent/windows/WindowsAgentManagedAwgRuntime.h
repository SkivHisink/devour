#pragma once
#ifdef _WIN32
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsManagedAwgNetworkObserver.h"
#include "agent/windows/WindowsManagedAwgPhaseStore.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/StageProfileJournal.h"
#include "agent/ProtectionState.h"
#include <functional>

namespace devour::agent {
struct WindowsManagedAwgOwnerContext {
    std::string machineSessionId;
    std::string sessionId;
    std::string leaseId;
    std::string principalDigest;
    std::string logonDigest;
    std::uint64_t authorizationEpoch{0U};
    std::string profileDigest;
};
[[nodiscard]] std::optional<WindowsManagedAwgOwnerContext> windowsManagedAwgOwnerContext(
    const StageProfileJournalRecord&, const protection::JournalRecord&, std::string_view candidateId) noexcept;
struct WindowsAgentManagedAwgRuntimeConfiguration {
    WindowsAmneziaWireGuardTunnelLibraryConfiguration library;
    std::filesystem::path helperExecutablePath;
    std::string helperExecutableSha256;
    // Service-private protected lease/stage producer, never an IPC field.
    std::function<std::optional<WindowsManagedAwgOwnerContext>(std::string_view candidateId)> ownerContext;
    // Shared with WG and both AWG slots; only this owner mutates payload/WFP.
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy;
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids;
    std::function<bool()> routingRulesSelected;
};
class WindowsAgentManagedAwgRuntime final : public IAmneziaWireGuardRuntime {
public:
    WindowsAgentManagedAwgRuntime(WindowsAgentManagedAwgRuntimeConfiguration,
        std::shared_ptr<WindowsAmneziaWireGuardRuntime>, std::shared_ptr<WindowsWireGuardWfpLeakGuard>,
        std::shared_ptr<IWindowsManagedAwgEndpointPermit>, std::shared_ptr<IWindowsManagedAwgNetworkObserver>,
        std::shared_ptr<IWindowsManagedAwgPhaseStore>, std::function<bool()> capabilityVerification = {});
    [[nodiscard]] bool requiresAgentManagedFirewall() const noexcept override { return true; }
    [[nodiscard]] bool agentManagedAvailable() const noexcept override;
    [[nodiscard]] std::size_t capacity() const noexcept override { return 1U; }
    void resetConnectCancellation() noexcept override { inner_->resetConnectCancellation(); }
    void requestConnectCancellation() noexcept override { inner_->requestConnectCancellation(); }
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnAdapterCapabilitySnapshot capabilitySnapshot() const noexcept override;
    // No legacy invocation or text-selected firewall fallback.
    [[nodiscard]] VpnInstanceResult start(std::string_view, profile::SecretBytes) override;
    [[nodiscard]] VpnInstanceResult startManaged(const AgentProfileCandidate&,
        const WireGuardConfiguration&, profile::SecretBytes) override;
    [[nodiscard]] VpnInstanceResult startManagedStandby(const AgentProfileCandidate&,
        const WireGuardConfiguration&, profile::SecretBytes) override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult stop(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor> instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(VpnInstanceHandle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(VpnInstanceHandle) noexcept override;
    [[nodiscard]] bool debtClean() noexcept;
    [[nodiscard]] bool recoveryDebtIsolatedToUnownedLegacyRoutes() noexcept;
    [[nodiscard]] bool failedStartSettled() noexcept override;
    [[nodiscard]] std::wstring_view serviceName() const noexcept { return inner_->serviceName(); }
    [[nodiscard]] const std::filesystem::path& stateDirectory() const noexcept { return inner_->stateDirectory(); }
    [[nodiscard]] const IWindowsWireGuardNetworkPolicy* payloadPolicy() const noexcept { return config_.networkPolicy.get(); }
    [[nodiscard]] const WindowsWireGuardWfpLeakGuard* globalGuard() const noexcept { return guard_.get(); }
    [[nodiscard]] const IWindowsManagedAwgEndpointPermit* endpointPermit() const noexcept { return endpoint_.get(); }
private:
    [[nodiscard]] bool verifyCapability(bool activation) const noexcept;
    [[nodiscard]] VpnInstanceResult startManagedInternal(const AgentProfileCandidate&,
        const WireGuardConfiguration&, profile::SecretBytes, bool standby);
    [[nodiscard]] VpnAdapterResult changePayload(VpnInstanceHandle, bool promote, bool suspend) noexcept;
    [[nodiscard]] bool transitionLocked(AgentManagedAwgJournalRecord&, AgentManagedAwgJournalPhase,
        std::optional<AgentManagedAwgNativeObservation> = std::nullopt,
        std::optional<AgentManagedAwgNetworkReceipt> = std::nullopt);
    [[nodiscard]] VpnAdapterResult cleanupLocked() noexcept;
    [[nodiscard]] VpnInstanceResult failStartLocked(VpnAdapterError) noexcept;
    WindowsAgentManagedAwgRuntimeConfiguration config_;
    std::shared_ptr<WindowsAmneziaWireGuardRuntime> inner_;
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard_;
    std::shared_ptr<IWindowsManagedAwgEndpointPermit> endpoint_;
    std::shared_ptr<IWindowsManagedAwgNetworkObserver> network_;
    std::shared_ptr<IWindowsManagedAwgPhaseStore> journal_;
    // Native verification by default; bounded offline fake effect seam only.
    std::function<bool()> capabilityVerification_;
    mutable WindowsAmneziaWireGuardAvailabilityCache availabilityCache_;
    mutable std::mutex mutex_;
    VpnInstanceHandle active_{InvalidVpnInstanceHandle};
    WindowsTrafficJournalOwnedProcess journalProcess_;
    WindowsWireGuardNetworkPlanRole payloadRole_{WindowsWireGuardNetworkPlanRole::Active};
    bool payloadTransitionDebt_{false};
    bool failedStartDebt_{false};
};
// Two separately isolated SCM helpers; handles are allocated in the pool and
// never alias the independent single-instance runtime handle spaces.
class WindowsAgentManagedAwgRuntimePool final : public IAmneziaWireGuardRuntime {
public:
    WindowsAgentManagedAwgRuntimePool(std::shared_ptr<WindowsAgentManagedAwgRuntime> primary,
        std::shared_ptr<WindowsAgentManagedAwgRuntime> reserve);
    [[nodiscard]] bool requiresAgentManagedFirewall() const noexcept override { return true; }
    [[nodiscard]] bool agentManagedAvailable() const noexcept override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnAdapterCapabilitySnapshot capabilitySnapshot() const noexcept override;
    [[nodiscard]] std::size_t capacity() const noexcept override { return supportsStandby() ? 2U : 1U; }
    void resetConnectCancellation() noexcept override;
    void requestConnectCancellation() noexcept override;
    [[nodiscard]] VpnInstanceResult start(std::string_view, profile::SecretBytes) override;
    [[nodiscard]] VpnInstanceResult startManaged(const AgentProfileCandidate&, const WireGuardConfiguration&, profile::SecretBytes) override;
    [[nodiscard]] VpnInstanceResult startManagedStandby(const AgentProfileCandidate&, const WireGuardConfiguration&, profile::SecretBytes) override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult stop(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor> instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(VpnInstanceHandle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(VpnInstanceHandle) noexcept override;
    [[nodiscard]] bool debtClean() noexcept;
    [[nodiscard]] bool recoveryDebtIsolatedToUnownedLegacyRoutes() noexcept;
    [[nodiscard]] bool failedStartSettled() noexcept override;
private:
    struct Slot { std::shared_ptr<WindowsAgentManagedAwgRuntime> runtime; VpnInstanceHandle handle{0U}; VpnInstanceHandle innerHandle{0U}; };
    [[nodiscard]] VpnInstanceResult startInternal(const AgentProfileCandidate&, const WireGuardConfiguration&, profile::SecretBytes, bool);
    [[nodiscard]] Slot* find(VpnInstanceHandle) noexcept;
    [[nodiscard]] const Slot* find(VpnInstanceHandle) const noexcept;
    std::array<Slot, 2U> slots_;
    mutable std::mutex mutex_;
    VpnInstanceHandle nextHandle_{1U};
};
// New namespace is considered even when AWG is disabled, during update and
// privileged rollback. This reads protected metadata only and releases nothing.
[[nodiscard]] bool windowsManagedAwgDebtClean(const std::filesystem::path&) noexcept;
} // namespace devour::agent
#endif
