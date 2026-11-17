#pragma once

#if defined(__APPLE__)

#include "profile/SecretBytes.h"

#include <memory>
#include <string>

namespace devour::agent::apple_tunnel {

enum class ApplePacketTunnelState {
    Unavailable,
    Disconnected,
    Connecting,
    Connected,
    Reasserting,
    Disconnecting,
    Invalid,
};

enum class ApplePacketTunnelControllerError {
    None,
    InvalidRequest,
    Busy,
    HandoffFailure,
    PreferencesFailure,
    StartFailure,
    StopFailure,
    Unavailable,
    ProfileValidityRejected,
};

struct ApplePacketTunnelSnapshot {
    ApplePacketTunnelState state{ApplePacketTunnelState::Unavailable};
    ApplePacketTunnelControllerError error{
        ApplePacketTunnelControllerError::Unavailable};
    bool operationPending{false};
};

// Main-app owner for the system Network Extension lifecycle. The only value
// sent through startTunnel(options:) is a random, non-secret activation ID;
// RBMH0001 stays in the one-use shared data-protection Keychain record.
class ApplePacketTunnelController final {
public:
    ApplePacketTunnelController(
        std::string providerBundleIdentifier,
        std::string localizedDescription,
        std::string handoffService,
        std::string keychainAccessGroup);
    ~ApplePacketTunnelController();

    ApplePacketTunnelController(const ApplePacketTunnelController&) = delete;
    ApplePacketTunnelController& operator=(
        const ApplePacketTunnelController&) = delete;

    [[nodiscard]] ApplePacketTunnelControllerError startPreparedOwned(
        profile::SecretBytes handoff) noexcept;
    [[nodiscard]] ApplePacketTunnelControllerError stop() noexcept;
    [[nodiscard]] ApplePacketTunnelSnapshot snapshot() const noexcept;

private:
    class State;
    std::shared_ptr<State> state_;
};

} // namespace devour::agent::apple_tunnel

#endif
