#pragma once

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_VPN_HOST_CONTRACT)

#include "agent/android/AndroidVpnServiceProtocol.h"
#include "profile/SecretBytes.h"

namespace devour::agent::android_vpn {

// Synchronous JNI facade over the Android process-local service coordinator.
// Consent itself remains asynchronous: requestConsent() returns the exact
// snapshot published after the system activity was queued, and callers must
// poll query() for the result. No method can report Active unless the Java
// service proves foreground, TUN ownership, and a running packet engine.
class AndroidVpnServiceBridge final {
public:
    [[nodiscard]] protocol::Snapshot query() const;
    [[nodiscard]] protocol::Snapshot requestConsent() const;
    // Takes ownership of one RBPH0001 engine handoff and its route capability.
    // Android receives mutable byte[] objects directly; no key-bearing string
    // or Intent extra is created.
    [[nodiscard]] protocol::Snapshot requestPreparedStart(
        profile::SecretBytes handoff,
        profile::SecretBytes routeToken) const;
    [[nodiscard]] protocol::Snapshot requestPreparedPlan(
        profile::SecretBytes plan) const;
    [[nodiscard]] std::optional<protocol::OwnedSnapshot> queryOwnedSession() const;
    void clearUserStop(std::uint64_t epoch) const;
    [[nodiscard]] protocol::Snapshot requestOwnedStop(
        const protocol::OwnedSnapshot& expected) const;
    [[nodiscard]] protocol::Snapshot requestStart() const;
    [[nodiscard]] protocol::Snapshot requestStop() const;

private:
    enum class Operation : int {
        Query = 0,
        RequestConsent = 1,
        Start = 2,
        Stop = 3,
    };

    [[nodiscard]] protocol::Snapshot transact(Operation operation) const;
};

} // namespace devour::agent::android_vpn

#endif
