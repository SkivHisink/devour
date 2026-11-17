#pragma once

#include "agent/OpenVpnAdapter.h"
#include "agent/OpenVpnLanContract.h"

#include <chrono>
#include <cstddef>
#include <memory>
#include <span>

namespace devour::agent {

// This seam must name a dedicated LAN-only runtime and journal. In particular,
// a runtime registered with the managed primary adapter registry is forbidden.
class IOpenVpnLanRuntime : public IOpenVpnRuntime {
public:
    [[nodiscard]] virtual bool lanOnly() const noexcept = 0;
    [[nodiscard]] virtual VpnInstanceResult startLan(
        std::string_view candidateId,
        OpenVpnConfiguration configuration,
        std::span<const WireGuardIpPrefix> routes) = 0;
    [[nodiscard]] virtual bool lanProtectionRetained() const noexcept = 0;
    // Includes retained protected destinations after disconnect/recovery.
    [[nodiscard]] virtual std::vector<WireGuardIpPrefix> lanRoutes() const = 0;
    // Positive observation of this instance's committed destination routes.
    // Internet reachability is deliberately not part of LAN authentication.
    [[nodiscard]] virtual bool lanRoutesCommitted(
        VpnInstanceHandle handle) noexcept = 0;
};

struct OpenVpnLanSessionConfiguration {
    bool watchdogEnabled{true};
    std::chrono::milliseconds watchdogInterval{1000};
    std::size_t maximumIdempotencyEntries{64U};
};

// Serializes only its own runtime. It never has access to the primary registry.
// Credentials are consumed for one start; the bounded replay cache holds only
// request keys and framed payload digests. No profile is persisted here.
class OpenVpnLanSession final : public IOpenVpnLanSession {
public:
    explicit OpenVpnLanSession(
        std::shared_ptr<IOpenVpnLanRuntime> runtime,
        OpenVpnLanSessionConfiguration configuration = {});
    ~OpenVpnLanSession() override;

    OpenVpnLanSession(const OpenVpnLanSession&) = delete;
    OpenVpnLanSession& operator=(const OpenVpnLanSession&) = delete;

    [[nodiscard]] OpenVpnLanStatus connect(
        OpenVpnLanConnectRequest request, std::string idempotencyKey) override;
    [[nodiscard]] OpenVpnLanStatus disconnect(std::string idempotencyKey) override;
    [[nodiscard]] OpenVpnLanStatus status() override;
    [[nodiscard]] OpenVpnLanStatus releaseProtection(
        std::string idempotencyKey) override;
    [[nodiscard]] bool acknowledge(std::string_view idempotencyKey) noexcept override;
    void abandon(std::string_view idempotencyKey) noexcept override;
    // Explicit service stop barrier. Joins the watchdog and cleans only this
    // runtime before the host publishes SERVICE_STOPPED; never releases blocks.
    [[nodiscard]] bool shutdown() noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace devour::agent
