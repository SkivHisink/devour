#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsHysteria2Runtime.h"

#include <array>
#include <map>
#include <mutex>

namespace devour::agent {

// Two fixed, disjoint child processes share the agent's one network owner.
// Outer handles never alias the slot-local handles returned by either child.
class WindowsHysteria2RuntimePool final : public IHysteria2Runtime {
public:
    WindowsHysteria2RuntimePool(
        std::shared_ptr<WindowsHysteria2Runtime> primary,
        std::shared_ptr<WindowsHysteria2Runtime> reserve);
    void resetConnectCancellation() noexcept override {
        for (const auto& slot : slots_) slot->resetConnectCancellation();
    }
    void requestConnectCancellation() noexcept override {
        for (const auto& slot : slots_) slot->requestConnectCancellation();
    }
    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool ownedRetirementPending() const noexcept;
    [[nodiscard]] std::vector<std::uint64_t> ownedRetirementLeaseKeys() const;
    [[nodiscard]] bool retirementPayloadsDetached() const noexcept;
    [[nodiscard]] bool agentManagedProtectionAvailable() const noexcept override;
    [[nodiscard]] bool supportsStandby() const noexcept override;
    [[nodiscard]] VpnInstanceResult start(std::string_view, const WireGuardEndpoint&,
        std::uint16_t, profile::SecretBytes) override;
    [[nodiscard]] VpnInstanceResult startConfigured(
        std::string_view, Hysteria2Configuration) override;
    [[nodiscard]] VpnInstanceResult startConfiguredStandby(
        std::string_view, Hysteria2Configuration) override;
    [[nodiscard]] VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle, const VpnStandbyProbeContext&) noexcept override;
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult stop(VpnInstanceHandle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor> instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(VpnInstanceHandle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(VpnInstanceHandle) noexcept override;

private:
    struct Binding {
        std::size_t slot;
        VpnInstanceHandle inner;
        bool active;
        std::string candidateId;
        std::uint64_t interfaceLuid;
    };
    [[nodiscard]] VpnInstanceResult startInternal(
        std::string_view, Hysteria2Configuration, bool standby);
    [[nodiscard]] VpnAdapterResult stopAllLocked(bool recover) noexcept;
    std::array<std::shared_ptr<WindowsHysteria2Runtime>, 2U> slots_;
    mutable std::mutex mutex_;
    std::map<VpnInstanceHandle, Binding> bindings_;
    VpnInstanceHandle nextHandle_{1U};
};

} // namespace devour::agent

#endif
