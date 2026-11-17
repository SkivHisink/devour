#pragma once
#include "app/ClientUpdateController.h"
#include "agent/UpdateControl.h"
#include "client/UpdateReleaseTrust.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include <functional>
#include <mutex>
namespace devour::app {
struct ClientSignedUpdateEffects {
    // A future negotiated server URL supplies the bounded document. Neither
    // this runtime nor v1 policy invents an endpoint or online signing key.
    std::function<QString(const client::UpdateReleaseManifest&, std::stop_token,
        std::function<void(quint64)>)> download;
    std::function<agent::UpdatePrepareResult(const agent::UpdatePrepareRequest&)> prepareAuthenticated;
    std::function<agent::WindowsUpdateLaunchResult(std::string_view)> launchFixedVerifier;
};
// Verified immutable release body is retained through download, consent,
// authenticated preparation and privileged repeat verification. All external
// effects are injected; the default production controller remains gated until
// real pins and the negotiated server reference exist.
class ClientSignedUpdateRuntime final : public IClientUpdateRuntime {
public:
    ClientSignedUpdateRuntime(std::string signedDocument, client::UpdateReleaseTrustPolicy,
        std::shared_ptr<const profile::IWallClock>, ClientSignedUpdateEffects, bool installCapability);
    ClientUpdateSnapshot snapshot() const override;
    ClientUpdateSnapshot perform(ClientUpdateAction,const QString&,std::stop_token) override;
private:
    ClientUpdateSnapshot publish(ClientUpdateSnapshot);
    mutable std::mutex mutex_;
    std::string document_;
    std::optional<client::UpdateReleaseManifest> release_;
    std::shared_ptr<const profile::IWallClock> clock_;
    client::UpdateReleaseTrustPolicy policy_;
    ClientSignedUpdateEffects effects_;
    ClientUpdateSnapshot value_;
    QString artifact_;
};
}
