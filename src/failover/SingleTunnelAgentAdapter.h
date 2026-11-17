#pragma once

#include "failover/IMultiTunnelAgent.h"
#include "failover/IVpnAgent.h"

#include <optional>
#include <string>
#include <vector>

namespace devour::failover {

// Presents an existing single-tunnel `IVpnAgent` through the multi-tunnel
// contract, with a truthful capability set.
//
// This exists so the pool controller has one interface to program against
// while real backends are migrated one at a time. It does NOT add warm
// standby: the underlying `connect()` moves traffic immediately and
// `disconnect()` is global, so a prepared tunnel here is already active and a
// second concurrent prepare is refused rather than silently serialised.
class SingleTunnelAgentAdapter final : public IMultiTunnelAgent {
public:
    explicit SingleTunnelAgentAdapter(IVpnAgent& agent) noexcept;

    [[nodiscard]] TunnelAgentCapabilities capabilities() const override;

    [[nodiscard]] TunnelPrepareResult prepare(
        const Candidate& candidate) override;
    [[nodiscard]] bool activate(TunnelHandle handle) override;
    void drain(TunnelHandle handle) override;
    void destroy(TunnelHandle handle) override;

    [[nodiscard]] HealthSnapshot health(TunnelHandle handle) override;
    [[nodiscard]] PathState pathState(TunnelHandle handle) const override;
    [[nodiscard]] std::vector<TunnelDescriptor> tunnels() const override;
    [[nodiscard]] std::optional<TunnelHandle> activeTunnel() const override;

    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool isKillSwitchEnabled() const override;
    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override;

private:
    struct Instance {
        TunnelHandle handle{InvalidTunnelHandle};
        std::string candidateId;
        PathState state{PathState::Preparing};
    };

    IVpnAgent& agent_;
    std::optional<Instance> instance_;
    TunnelHandle nextHandle_{1U};
};

} // namespace devour::failover
