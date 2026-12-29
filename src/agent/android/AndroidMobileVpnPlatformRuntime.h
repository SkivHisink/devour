#pragma once

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_VPN_HOST_CONTRACT)

#include "agent/android/AndroidVpnServiceBridge.h"
#include "agent/mobile/MobileVpnAgent.h"

namespace devour::agent::android_vpn {

class AndroidMobileVpnPlatformRuntime final
    : public mobile::IMobileVpnPlatformRuntime {
public:
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot
    snapshot() noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot
    requestConsent() noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot startPreparedOwned(
        profile::SecretBytes handoff,
        profile::SecretBytes routeToken) noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot
    stop() noexcept override;
    [[nodiscard]] bool supportsServiceFailover() const noexcept override { return true; }
    void clearUserStop(std::uint64_t epoch) noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot startPreparedPlanOwned(
        profile::SecretBytes plan) noexcept override;
    [[nodiscard]] mobile::MobileVpnPlatformSnapshot stopOwned(
        const mobile::MobileVpnOwnedSession& expected) noexcept override;

private:
    [[nodiscard]] static mobile::MobileVpnPlatformSnapshot map(
        const protocol::Snapshot& snapshot) noexcept;

    AndroidVpnServiceBridge bridge_;
};

} // namespace devour::agent::android_vpn

#endif
