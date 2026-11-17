#pragma once

#if defined(__APPLE__)

#include "agent/apple/ApplePacketTunnelController.h"
#include "agent/mobile/MobileStageProfileActivation.h"
#include "agent/mobile/MobileVpnAgent.h"

#include <atomic>
#include <string>

namespace devour::agent::apple_tunnel {

class AppleMobileEndpointPreparer final
    : public mobile::IMobileEndpointPreparer {
public:
    [[nodiscard]] std::optional<mobile::MobileEndpointPreparation>
    prepare(
        const WireGuardEndpoint& signedEndpoint,
        std::optional<std::string_view> hostname) noexcept override;
};

class AppleMobileVpnPlatformRuntime final
    : public mobile::IMobileVpnPlatformRuntime {
public:
    AppleMobileVpnPlatformRuntime(
        std::string providerBundleIdentifier,
        std::string localizedDescription,
        std::string handoffService,
        std::string keychainAccessGroup);

    [[nodiscard]] mobile::MobileVpnPlatformSnapshot
    snapshot() noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot
    requestConsent() noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot startPreparedOwned(
        profile::SecretBytes handoff,
        profile::SecretBytes routeToken) noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot
    stop() noexcept override;

private:
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot map(
        const ApplePacketTunnelSnapshot& snapshot) const noexcept;

    ApplePacketTunnelController controller_;
    std::atomic<std::uint64_t> generation_{1U};
};

} // namespace devour::agent::apple_tunnel

#endif
