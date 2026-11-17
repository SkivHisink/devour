#pragma once

#include "app/ClientLifecycleController.h"
#include "app/SignedSubscriptionRuntime.h"
#include "client/DeviceCredentialStore.h"

#include <filesystem>
#include <functional>
#include <memory>

namespace devour::app {

struct CachedSubscriptionOnlyConfiguration {
    std::filesystem::path rootDirectory;
    profile::TrustedSigningKeys signingKeys;
    profile::SemanticVersion currentClientVersion;
    // Empty uses an owned SystemWallClock. Tests inject an owned fake clock.
    std::shared_ptr<const profile::IWallClock> wallClock;
    SubscriptionSteadyClock steadyClock;
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
};

// Narrow composition when the VPN service is unavailable. The only identity
// source is the protected credential store; no agent, API, session, tunnel
// route or listener dependency exists. Subscription network callbacks are
// permanently TransportFailure, so only signed local cache can be displayed.
// Cache verification requires an exact existing protected floor and has no
// advance/create/reset path, including deletion after presence preflight.
class CachedSubscriptionOnlyRuntime final : public IClientLifecycleRuntime {
public:
    CachedSubscriptionOnlyRuntime(CachedSubscriptionOnlyConfiguration configuration,
        std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
        std::shared_ptr<profile::IManifestVersionStore> policyVersionStore);
    ~CachedSubscriptionOnlyRuntime() override;

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override;
    [[nodiscard]] ClientLifecycleSnapshot observe() override;
    [[nodiscard]] bool retryCompositionOnBootstrap() const noexcept override { return true; }
    [[nodiscard]] bool signedSubscriptionRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() override;
    [[nodiscard]] ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override;

private:
    [[nodiscard]] client::DeviceCredentialStoreError loadProtectedIdentity();
    class Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::unique_ptr<IClientLifecycleRuntime> makeCachedSubscriptionOnlyRuntime(
    CachedSubscriptionOnlyConfiguration configuration,
    std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
    std::shared_ptr<profile::IManifestVersionStore> policyVersionStore);

} // namespace devour::app
