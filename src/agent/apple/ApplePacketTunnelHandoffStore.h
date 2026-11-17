#pragma once

#if defined(__APPLE__) || \
    defined(DEVOUR_APPLE_PACKET_TUNNEL_HOST_CONTRACT)

#include "profile/SecretBytes.h"

#include <optional>
#include <string>
#include <string_view>

namespace devour::agent::apple_tunnel {

enum class ApplePacketTunnelHandoffError {
    None,
    InvalidRequest,
    Conflict,
    AccessDenied,
    StorageFailure,
    Unavailable,
    ProfileValidityRejected,
};

struct ApplePacketTunnelHandoffStageResult {
    std::optional<std::string> activationAttemptId;
    ApplePacketTunnelHandoffError error{
        ApplePacketTunnelHandoffError::None};

    [[nodiscard]] bool staged() const noexcept
    {
        return activationAttemptId.has_value() &&
            error == ApplePacketTunnelHandoffError::None;
    }
};

// Main-app writer for the extension's one-use shared-Keychain handoff. The
// payload is stored as raw RBPH0001 value data under a random, non-secret
// account. ApplePacketTunnelHandoffStore consumes its SecretBytes argument on
// every path; the extension deletes the exact item before parsing it.
class ApplePacketTunnelHandoffStore final {
public:
    ApplePacketTunnelHandoffStore(
        std::string service,
        std::string accessGroup);

    [[nodiscard]] ApplePacketTunnelHandoffStageResult stageOwned(
        profile::SecretBytes handoff) const noexcept;

    [[nodiscard]] ApplePacketTunnelHandoffError remove(
        std::string_view activationAttemptId) const noexcept;

private:
    std::string service_;
    std::string accessGroup_;
};

} // namespace devour::agent::apple_tunnel

#endif
