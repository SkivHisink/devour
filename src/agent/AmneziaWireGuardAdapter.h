#pragma once

#include "agent/VpnAdapter.h"
#include "agent/WireGuardConfiguration.h"

#include <memory>
#include <functional>

namespace devour::agent {

class IAmneziaWireGuardRuntime {
public:
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    [[nodiscard]] virtual bool requiresAgentManagedFirewall() const noexcept { return false; }
    [[nodiscard]] virtual bool agentManagedAvailable() const noexcept { return false; }
    [[nodiscard]] virtual VpnInstanceResult startManaged(const AgentProfileCandidate&,
        const WireGuardConfiguration&, profile::SecretBytes) { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual bool supportsStandby() const noexcept { return false; }
    [[nodiscard]] virtual VpnInstanceResult startManagedStandby(const AgentProfileCandidate&,
        const WireGuardConfiguration&, profile::SecretBytes) { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult promoteStandby(VpnInstanceHandle) noexcept { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult suspendActive(VpnInstanceHandle) noexcept { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual VpnAdapterResult resumeActive(VpnInstanceHandle) noexcept { return {.error = VpnAdapterError::BackendUnavailable}; }
    [[nodiscard]] virtual std::size_t capacity() const noexcept = 0;

    [[nodiscard]] virtual VpnAdapterCapabilitySnapshot capabilitySnapshot() const noexcept
    {
        const bool admission = !requiresAgentManagedFirewall() || agentManagedAvailable();
        const bool standby = admission && supportsStandby();
        return {.capacity = capacity(), .credentialAdmissionAvailable = admission,
            .supportsStandby = standby, .supportsActiveHandover = standby};
    }

    [[nodiscard]] virtual VpnInstanceResult start(
        std::string_view candidateId,
        profile::SecretBytes quickConfiguration) = 0;

    [[nodiscard]] virtual VpnAdapterResult stop(
        VpnInstanceHandle handle) noexcept = 0;

    [[nodiscard]] virtual VpnAdapterResult stopAll() noexcept = 0;

    [[nodiscard]] virtual VpnAdapterResult recover() noexcept = 0;

    // Positive proof that a start which failed without a handle left nothing
    // behind. Must not wait. False means unknown.
    [[nodiscard]] virtual bool failedStartSettled() noexcept { return false; }

    [[nodiscard]] virtual std::vector<VpnInstanceDescriptor>
    instances() const = 0;

    [[nodiscard]] virtual std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept = 0;

    [[nodiscard]] virtual std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept = 0;

    [[nodiscard]] virtual VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept = 0;

    virtual ~IAmneziaWireGuardRuntime() = default;
};

class AmneziaWireGuardAdapter final : public IVpnAdapter {
public:
    using EndpointResolver = std::function<std::optional<WireGuardIpAddress>(std::string_view)>;
    explicit AmneziaWireGuardAdapter(
        std::shared_ptr<IAmneziaWireGuardRuntime> runtime,
        EndpointResolver endpointResolver = {});
    void resetConnectCancellation() noexcept override;
    void requestConnectCancellation() noexcept override;
    [[nodiscard]] bool credentialAdmissionAvailable() const noexcept override;
    [[nodiscard]] bool agentManagedProtectionAvailable() const noexcept override;

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnAdapterCapabilitySnapshot capabilitySnapshot() const noexcept override;
    [[nodiscard]] VpnInstanceResult createStandby(const AgentProfileCandidate&, profile::SecretBytes) override;
    [[nodiscard]] bool abandonedCreationSettled() noexcept override { return runtime_->failedStartSettled(); }
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle) noexcept override;

    [[nodiscard]] VpnInstanceResult create(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;

    [[nodiscard]] VpnAdapterResult destroy(
        VpnInstanceHandle handle) noexcept override;

    [[nodiscard]] VpnAdapterResult destroyAll() noexcept override;

    [[nodiscard]] VpnAdapterResult recover() noexcept override;

    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override;

    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override;

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override;

    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override;

private:
    [[nodiscard]] VpnInstanceResult createInternal(const AgentProfileCandidate&, profile::SecretBytes, bool standby);
    std::shared_ptr<IAmneziaWireGuardRuntime> runtime_;
    EndpointResolver endpointResolver_;
};

} // namespace devour::agent
