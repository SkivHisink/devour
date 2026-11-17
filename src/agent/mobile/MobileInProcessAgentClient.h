#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/mobile/MobileStageProfileActivation.h"
#include "agent/mobile/MobileStageProfileStore.h"
#include "client/DeviceCredentialStore.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent::mobile {

struct MobileStageProfileRecovery {
    std::optional<StageProfileRequest> request;
    LocalAgentError error{LocalAgentError::Unavailable};

    [[nodiscard]] bool recovered() const noexcept
    {
        return request.has_value() && error == LocalAgentError::None;
    }
};

// Portable mobile control-plane agent. It owns no tunnel and advertises no
// session or health commands. Stage/recovery open every HPKE envelope only
// long enough to validate the WireGuard configuration against current policy;
// durable storage receives ciphertext-only RBMS0001 / anchored RBMS0002.
class MobileInProcessAgentClient final : public ILocalAgentClient {
public:
    MobileInProcessAgentClient(
        std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
        std::unique_ptr<IMobileStageProfileRecordBackend> stageBackend);
    MobileInProcessAgentClient(
        std::unique_ptr<client::IDeviceCredentialStore> credentialStore,
        std::unique_ptr<IMobileStageProfileRecordBackend> stageBackend,
        std::vector<std::string> supportedProtocols,
        bool sessionRuntimeAvailable = false,
        std::shared_ptr<IProfileValidityClock> validityClock = {},
        std::unique_ptr<IMobileStageProfileRecordBackend> identityBackend = {});

    [[nodiscard]] LocalAgentCapabilities capabilities() override;
    [[nodiscard]] AgentEncryptionIdentityResult encryptionIdentity() override;
    [[nodiscard]] LocalAgentResult stageProfile(
        StageProfileRequest request) override;
    [[nodiscard]] MobileStageProfileRecovery recoverStagedProfile();
    [[nodiscard]] MobileStageProfileActivationResult activateStagedProfile(
        const LocalAgentSessionSelection& selection,
        IMobileWireGuardEndpointPreparer& endpointPreparer);
    [[nodiscard]] LocalAgentError invalidateStagedProfile(
        const LocalAgentSessionSelection& selection,
        LocalAgentSessionError failure);

private:
    [[nodiscard]] AgentEncryptionIdentityLoad loadAgentIdentity();
    [[nodiscard]] std::shared_ptr<IProfileValidityClock> authenticatedValidityClock();
    [[nodiscard]] LocalAgentError rejectValidity(
        const StageProfileRequest& request, LocalAgentSessionError error);
    [[nodiscard]] LocalAgentError validateEncryptedProfile(
        const StageProfileRequest& request,
        ProfileValidityLease& lease);

    std::unique_ptr<client::IDeviceCredentialStore> credentialStore_;
    std::unique_ptr<IMobileStageProfileRecordBackend> stageBackend_;
    MobileStageProfileAtomicStore stageStore_;
    std::vector<std::string> supportedProtocols_;
    bool sessionRuntimeAvailable_{false};
    std::shared_ptr<IProfileValidityClock> validityClock_;
    std::unique_ptr<IMobileStageProfileRecordBackend> identityBackend_;
};

} // namespace devour::agent::mobile
