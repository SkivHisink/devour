#pragma once

#include "agent/TypedProtocolConfigurations.h"
#include "agent/VpnAdapter.h"

#include <memory>

namespace devour::agent {

class IXrayRealityRuntime {
public:
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    [[nodiscard]] virtual std::size_t capacity() const noexcept = 0;
    [[nodiscard]] virtual VpnInstanceResult start(
        std::string_view candidateId,
        XrayRealityConfiguration configuration) = 0;
    [[nodiscard]] virtual VpnInstanceResult startWireGuard(
        std::string_view, WireGuardConfiguration)
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual bool supportsStandby() const noexcept { return false; }
    [[nodiscard]] virtual VpnInstanceResult startStandby(
        std::string_view candidateId, XrayRealityConfiguration configuration)
    {
        (void)candidateId; (void)configuration;
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    [[nodiscard]] virtual VpnInstanceResult startWireGuardStandby(
        std::string_view, WireGuardConfiguration)
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnInstanceResult startHysteria2(
        std::string_view, Hysteria2Configuration, bool)
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnInstanceResult startAmneziaWireGuard(
        std::string_view, AmneziaWireGuardConfiguration, bool)
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
    {
        (void)handle; (void)context;
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    [[nodiscard]] virtual VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept
    {
        (void)handle; return {.error = VpnAdapterError::BackendUnavailable};
    }
    [[nodiscard]] virtual VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept
    {
        (void)handle; return {.error = VpnAdapterError::BackendUnavailable};
    }
    [[nodiscard]] virtual VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept
    {
        (void)handle; return {.error = VpnAdapterError::BackendUnavailable};
    }
    [[nodiscard]] virtual VpnAdapterResult stop(
        VpnInstanceHandle handle) noexcept = 0;
    [[nodiscard]] virtual VpnAdapterResult stopAll() noexcept = 0;
    [[nodiscard]] virtual VpnAdapterResult recover() noexcept = 0;
    [[nodiscard]] virtual VpnAdapterResult releaseProtection() noexcept
    {
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    [[nodiscard]] virtual std::vector<VpnInstanceDescriptor>
    instances() const = 0;
    [[nodiscard]] virtual std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept = 0;
    [[nodiscard]] virtual std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept = 0;
    [[nodiscard]] virtual VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept = 0;
    virtual ~IXrayRealityRuntime() = default;
};

class XrayRealityAdapter final : public IVpnAdapter {
public:
    explicit XrayRealityAdapter(std::shared_ptr<IXrayRealityRuntime> runtime);

    void resetConnectCancellation() noexcept override { runtime_->resetConnectCancellation(); }
    void requestConnectCancellation() noexcept override { runtime_->requestConnectCancellation(); }

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] VpnInstanceResult create(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;
    [[nodiscard]] bool agentManagedProtectionAvailable() const noexcept override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnInstanceResult createStandby(
        const AgentProfileCandidate& candidate, profile::SecretBytes plaintext) override;
    [[nodiscard]] VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult destroy(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult destroyAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override;

private:
    std::shared_ptr<IXrayRealityRuntime> runtime_;
};

} // namespace devour::agent
