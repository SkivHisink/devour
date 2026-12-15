#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsXrayRealityRuntime.h"

#include <array>
#include <map>
#include <memory>
#include <mutex>

namespace devour::agent {

// Two concrete single-process children, never two handles into one process API.
// Fixed slot identity survives promotion; the outer handle binds its exact
// candidate, child-local handle and TUN LUID throughout the entire lifecycle.
class WindowsXrayRealityRuntimePool final : public IXrayRealityRuntime {
public:
    WindowsXrayRealityRuntimePool(
        std::shared_ptr<WindowsXrayRealityRuntime> primary,
        std::shared_ptr<WindowsXrayRealityRuntime> reserve);
    ~WindowsXrayRealityRuntimePool() override;

    void resetConnectCancellation() noexcept override {
        for (const auto& child : children_) child->resetConnectCancellation();
    }
    void requestConnectCancellation() noexcept override {
        for (const auto& child : children_) child->requestConnectCancellation();
    }

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool ownedRetirementPending() const noexcept;
    [[nodiscard]] std::vector<std::uint64_t> ownedRetirementLeaseKeys() const;
    [[nodiscard]] bool retirementPayloadsDetached() const noexcept;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId, XrayRealityConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startWireGuard(
        std::string_view candidateId, WireGuardConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startStandby(
        std::string_view candidateId, XrayRealityConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startWireGuardStandby(
        std::string_view candidateId, WireGuardConfiguration configuration) override;
    [[nodiscard]] VpnInstanceResult startHysteria2(
        std::string_view candidateId, Hysteria2Configuration configuration, bool standby) override;
    [[nodiscard]] VpnInstanceResult startAmneziaWireGuard(
        std::string_view candidateId, AmneziaWireGuardConfiguration configuration, bool standby) override;
    [[nodiscard]] VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult stop(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor> instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult applyRoutingRules(const SplitTunnelPolicy& policy,
        const std::function<bool()>& publish = {}) noexcept;
    [[nodiscard]] bool liveApplicationPolicyAvailable() noexcept;
    using LiveApplicationPolicyTransition = std::function<LocalAgentError(
        const std::function<bool()>& publish, const std::function<bool()>& hold,
        const std::function<bool()>& rollback)>;
    [[nodiscard]] LocalAgentError applyApplicationPolicy(const SplitTunnelPolicy&,
        const LiveApplicationPolicyTransition&) noexcept;

private:
    enum class Role : std::uint8_t { Starting, Standby, Active, Suspended, FailedPromotion };
    struct Instance {
        std::size_t slot;
        VpnInstanceHandle childHandle{InvalidVpnInstanceHandle};
        std::string candidateId;
        std::uint64_t interfaceLuid{0U};
        Role role{Role::Starting};
    };
    [[nodiscard]] bool bound(const Instance& instance) const noexcept;
    [[nodiscard]] VpnInstanceResult startInternal(
        std::string_view candidateId, WindowsXrayEntry configuration, bool standby);
    [[nodiscard]] VpnAdapterResult stopLocked(VpnInstanceHandle handle) noexcept;
    std::array<std::shared_ptr<WindowsXrayRealityRuntime>, 2U> children_;
    mutable std::mutex mutex_;
    std::map<VpnInstanceHandle, Instance> instances_;
    VpnInstanceHandle nextHandle_{1U};
};

} // namespace devour::agent

#endif
