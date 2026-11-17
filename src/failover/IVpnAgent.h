#pragma once

#include "failover/FailoverTypes.h"

#include <string>
#include <utility>

namespace devour::failover {

struct AgentConnectResult {
    bool connected{false};
    std::string errorCode;

    [[nodiscard]] static AgentConnectResult success()
    {
        return {.connected = true, .errorCode = {}};
    }

    [[nodiscard]] static AgentConnectResult failure(std::string errorCode)
    {
        return {.connected = false, .errorCode = std::move(errorCode)};
    }
};

class IVpnAgent {
public:
    virtual void enableKillSwitch() = 0;
    virtual void disableKillSwitch() = 0;
    [[nodiscard]] virtual bool isKillSwitchEnabled() const = 0;

    [[nodiscard]] virtual AgentConnectResult connect(const Candidate& candidate) = 0;
    virtual void disconnect() = 0;
    [[nodiscard]] virtual HealthSnapshot health() = 0;
    // Cache-only adoption after an authenticated service-owned cleanup.
    // Never calls a native disconnect, release, or connect operation.
    [[nodiscard]] virtual bool adoptServiceOwnedCleanup(bool, bool) { return false; }

    virtual ~IVpnAgent() = default;
};

} // namespace devour::failover
