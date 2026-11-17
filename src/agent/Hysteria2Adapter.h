#pragma once

#include "agent/VpnAdapter.h"
#include "agent/WireGuardConfiguration.h"
#include "agent/TypedProtocolConfigurations.h"

#include <memory>

namespace devour::agent {

class IHysteria2Runtime {
public:
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    [[nodiscard]] virtual std::size_t capacity() const noexcept = 0;

    [[nodiscard]] virtual VpnInstanceResult start(
        std::string_view candidateId,
        const WireGuardEndpoint& endpoint,
        std::uint16_t mtu,
        profile::SecretBytes yamlConfiguration) = 0;

    // Typed start lets the privileged Windows runtime select its fixed slot
    // before rendering any engine configuration. Legacy runtimes keep their
    // existing renderer and single-instance start contract.
    [[nodiscard]] virtual VpnInstanceResult startConfigured(
        std::string_view candidateId, Hysteria2Configuration configuration);
    [[nodiscard]] virtual bool agentManagedProtectionAvailable() const noexcept
    { return false; }
    [[nodiscard]] virtual bool supportsStandby() const noexcept { return false; }
    [[nodiscard]] virtual VpnInstanceResult startConfiguredStandby(
        std::string_view, Hysteria2Configuration)
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle, const VpnStandbyProbeContext&) noexcept
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult promoteStandby(VpnInstanceHandle) noexcept
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult suspendActive(VpnInstanceHandle) noexcept
    { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult resumeActive(VpnInstanceHandle) noexcept
    { return {.error = VpnAdapterError::BackendUnavailable}; }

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

    virtual ~IHysteria2Runtime() = default;
};

class Hysteria2Adapter final : public IVpnAdapter {
public:
    explicit Hysteria2Adapter(std::shared_ptr<IHysteria2Runtime> runtime);

    void resetConnectCancellation() noexcept override { runtime_->resetConnectCancellation(); }
    void requestConnectCancellation() noexcept override { runtime_->requestConnectCancellation(); }

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool agentManagedProtectionAvailable() const noexcept override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnInstanceResult create(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;
    [[nodiscard]] VpnInstanceResult createStandby(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;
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
    [[nodiscard]] VpnInstanceResult createInternal(
        const AgentProfileCandidate&, profile::SecretBytes, bool standby);
    std::shared_ptr<IHysteria2Runtime> runtime_;
};

} // namespace devour::agent
